"""Local launcher, split service commands, and recovery tools."""

import argparse
import hashlib
import multiprocessing
import os
import secrets
import signal
import socket
import sqlite3
import sys
from contextlib import closing
from getpass import getpass
from pathlib import Path

import uvicorn

HOME = Path.home() / ".apex-vault"
DEFAULT = "http://127.0.0.1:8766"


def provision(home: Path):
    from .client import BOOTSTRAP, KEYFILE
    from .keys import create_private, private_dir

    private_dir(home)
    client, server = home / "client", home / "server"
    private_dir(client)
    private_dir(server)
    paths = [
        client / KEYFILE,
        client / BOOTSTRAP,
        server / "token.sha256",
        server / "vault.sqlite3",
    ]
    if any(p.exists() for p in paths):
        raise ValueError(
            "This location already contains vault files. Existing keys will be preserved."
        )
    token = secrets.token_hex(32).encode("ascii")
    create_private(client / BOOTSTRAP, token)
    create_private(server / "token.sha256", hashlib.sha256(token).hexdigest().encode("ascii"))
    from .server import initialize_database

    initialize_database(server)


def listen(port: int):
    if not 1024 <= port <= 65535:
        raise ValueError("Choose a port between 1024 and 65535.")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        sock.listen(128)
        return sock
    except OSError:
        sock.close()
        raise


def serve(app, sock):
    config = uvicorn.Config(
        app,
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        server_header=False,
        ws="none",
        timeout_graceful_shutdown=10,
    )
    uvicorn.Server(config).run(sockets=[sock])


def storage(directory: Path, sock, ready=None):
    from .keys import private_dir
    from .server import create_app

    private_dir(directory)
    app = create_app(directory)
    if ready is not None:
        ready.set()
    serve(app, sock)


def desktop(directory: Path, server: str | None, port: int, *, auto_open=False):
    from .client import BOOTSTRAP, KEYFILE
    from .local import create_app

    if server is not None and not any((directory / f).is_file() for f in (KEYFILE, BOOTSTRAP)):
        raise ValueError("No key or setup credential. Use init or restore-key first.")
    secret = secrets.token_hex(32)
    app = create_app(directory, server, secret, port)
    with listen(port) as sock:
        print("Open this private address in a trusted browser. Keep the link secret.")
        link = f"http://127.0.0.1:{port}/#{secret}"
        print(link, flush=True)
        if auto_open:
            import threading
            import webbrowser

            # The socket is already listening. Browser failure leaves the printed link usable.
            threading.Thread(target=webbrowser.open, args=(link,), daemon=True).start()
        serve(app, sock)


def start(home: Path, port: int, storage_port: int):
    if not (home / "server").exists() and not (home / "client").exists():
        provision(home)
    if not (home / "server" / "token.sha256").is_file():
        raise ValueError("Server credential missing. Restore your server directory.")
    if not (home / "server" / "vault.sqlite3").is_file():
        raise ValueError("Database missing. Restore your server backup before starting.")
    # Bind before issuing the local link, and start a fresh interpreter for storage.
    with listen(storage_port) as sock:
        context = multiprocessing.get_context("spawn")
        ready = context.Event()
        proc = context.Process(target=storage, args=(home / "server", sock, ready), daemon=True)
        proc.start()
    try:
        for _ in range(150):
            if ready.wait(0.1):
                break
            if not proc.is_alive():
                raise ValueError("Storage failed to start. Check its database and permissions.")
        else:
            raise ValueError("Storage did not start within 15 seconds.")
        desktop(home / "client", f"http://127.0.0.1:{storage_port}", port)
    finally:
        if proc.is_alive():
            proc.terminate()
        proc.join(12)
        if proc.is_alive():
            proc.kill()
            proc.join()


def snapshot(directory: Path, destination: Path):
    from .keys import create_private, private_dir

    database = directory / "vault.sqlite3"
    if not database.is_file():
        raise ValueError("Missing server database.")
    credential = (directory / "token.sha256").read_bytes()
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    private_dir(destination)
    create_private(destination / "token.sha256", credential)
    target = destination / "vault.sqlite3"
    target.touch(mode=0o600, exist_ok=False)
    with (
        closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source,
        closing(sqlite3.connect(target)) as dest,
    ):
        source.backup(dest)
        if dest.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("Snapshot failed verification. Discard the incomplete snapshot.")


def password():
    if not sys.stdin.isatty():
        raise ValueError("Run in an interactive terminal to keep the passphrase hidden.")
    return getpass("Vault passphrase: ")


def restore(directory: Path, source: Path):
    from .client import BOOTSTRAP, KEYFILE
    from .keys import Keys, create_private, private_dir

    private_dir(directory)
    if (directory / BOOTSTRAP).exists() or (directory / KEYFILE).exists():
        raise ValueError("Choose an empty client directory. Existing files were preserved.")
    with source.open("rb") as f:
        data = f.read(512 * 1024)
    Keys.unwrap(data, password())
    create_private(directory / KEYFILE, data)


def import_chats(args):
    from .client import MAX_BLOCKS, RemoteError, unlock
    from .he import WORDS_PER_BLOCK
    from .importer import iter_chats
    from .indexing import index_words

    chats = list(iter_chats(args.file))
    count = 0
    partial = 0
    for title, raw in chats:
        terms, scope = index_words(title, raw, "chat")
        count += max(1, (len(terms) + WORDS_PER_BLOCK - 1) // WORDS_PER_BLOCK)
        partial += scope == "partial"
    print(f"Chats {len(chats)} · Encrypted blocks {count} · Partially indexed {partial}")
    if args.dry_run or not chats:
        return
    client = unlock(args.directory, args.server, password())
    items = client.catalog()
    if sum(client.blocks(item) for item in items) + count > MAX_BLOCKS:
        raise ValueError("Insufficient index capacity. Choose a smaller export.")
    if sum(item["size"] + 28 for item in items) + sum(len(b) + 28 for _, b in chats) > 1 << 30:
        raise ValueError("Insufficient payload capacity. Choose a smaller export.")
    completed = 0
    try:
        for title, raw in chats:
            client.put(title, raw, "chat")
            completed += 1
    except (RemoteError, ValueError, KeyboardInterrupt):
        print(
            f"Interrupted after {completed} confirmed saves. Check the vault before retrying.",
            file=sys.stderr,
        )
        raise
    print(f"Imported {completed} chats.")


def main():
    if os.name == "posix":
        os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="APEX Vault • private storage and encrypted word search"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, help_text in [
        ("start", "Run both processes locally, initializing on first use"),
        ("init", "Provision separate client and server directories without starting"),
        ("server", "Run just the encrypted storage service on loopback"),
        ("client", "Run the trusted local browser application"),
        ("portal", "Connect to Railway and import chats from your local browser"),
        ("backup-server", "Make a consistent SQLite snapshot into a new directory"),
        ("restore-key", "Verify and restore a passphrase-protected client key"),
        ("import-chats", "Read supported conversations.json exports locally"),
    ]:
        p = sub.add_parser(name, help=help_text)
        if name in {"start", "init"}:
            p.add_argument("--home", type=Path, default=HOME)
        elif name == "portal":
            p.add_argument("--directory", type=Path, default=HOME / "cloud")
            p.add_argument("--no-browser", action="store_true")
        elif name in {"server", "backup-server"}:
            p.add_argument("--directory", type=Path, default=HOME / "server")
        else:
            p.add_argument("--directory", type=Path, default=HOME / "client")
        if name in {"client", "import-chats"}:
            p.add_argument("--server", default=DEFAULT)
        if name in {"client", "start", "server", "portal"}:
            p.add_argument("--port", type=int, default=8766 if name == "server" else 8765)
        if name == "start":
            p.add_argument("--storage-port", type=int, default=8766)
        if name in {"restore-key", "import-chats"}:
            p.add_argument("file", type=Path)
        if name == "import-chats":
            p.add_argument("--dry-run", action="store_true")
        if name == "backup-server":
            p.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.cmd == "init":
        provision(args.home)
        print("Provisioned. Keep the client directory on your trusted device.")
    elif args.cmd == "start":
        # Uvicorn re-raises SIGTERM on shutdown. Unwind the parent so the
        # storage subprocess also closes and releases its port.
        def terminate(_signal, _frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, terminate)
        start(args.home, args.port, args.storage_port)
    elif args.cmd == "server":
        print(f"Storage listening at http://127.0.0.1:{args.port}", flush=True)
        with listen(args.port) as sock:
            storage(args.directory, sock)
    elif args.cmd == "portal":
        desktop(args.directory, None, args.port, auto_open=not args.no_browser)
    elif args.cmd == "client":
        desktop(args.directory, args.server, args.port)
    elif args.cmd == "backup-server":
        snapshot(args.directory.resolve(), args.destination)
        print("Server snapshot verified. Keep a separate copy of the encrypted client key.")
    elif args.cmd == "restore-key":
        restore(args.directory, args.file)
        print("Key restored. Use the matching server database.")
    elif args.cmd == "import-chats":
        import_chats(args)
