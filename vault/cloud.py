"""Railway entry point. All writes go to the dedicated volume, never the image."""

import hmac
import os
import re
import sqlite3
import stat
from pathlib import Path

MOUNT = Path("/data")
SERVICE_ID = 10001
MARKER = ".apex-vault-v1"


class BootError(Exception):
    """Only fixed, non-sensitive configuration messages may reach startup logs."""


def configuration(env):
    digest = env.get("VAULT_TOKEN_SHA256", "")
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise BootError("Set VAULT_TOKEN_SHA256 to the lowercase SHA-256 hex digest.")
    if env.get("RAILWAY_VOLUME_MOUNT_PATH") != str(MOUNT):
        raise BootError("Attach a dedicated Railway volume at /data.")
    port = env.get("PORT", "8080")
    if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise BootError("Invalid PORT.")
    return digest, int(port)


def verify_mount(mountinfo: str):
    # stat().st_dev alone misses bind mounts on the same filesystem.
    for line in mountinfo.splitlines():
        left, _, right = line.partition(" - ")
        fields, backing = left.split(), right.split()
        if (
            len(fields) >= 6
            and fields[4] == str(MOUNT)
            and backing
            and "rw" in fields[5].split(",")
            and backing[0] not in {"overlay", "tmpfs", "ramfs"}
        ):
            return
    raise BootError("Missing writable persistent mount at /data.")


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _secure_directory(root: Path) -> tuple[Path, bool]:
    """Claim an empty volume once. Never recreate missing storage on a marked volume."""
    if root.is_symlink() or not root.is_dir():
        raise BootError("Invalid volume root.")
    marker = root / MARKER
    directory = root / "vault"
    fresh = not marker.exists()
    if fresh:
        if any(p.name != "lost+found" for p in root.iterdir()):
            raise BootError("Unrecognized or incomplete volume. Restore the full volume.")
        marker.touch(mode=0o600, exist_ok=False)
        directory.mkdir(mode=0o700)
    elif marker.is_symlink() or not marker.is_file():
        raise BootError("Invalid volume marker.")
    if directory.is_symlink() or not directory.is_dir():
        raise BootError("Vault directory missing. Restore the full volume.")

    if os.geteuid() == 0:
        # On a root-owned volume the service needs traversal, not write access to its root.
        if fresh:
            os.chown(directory, SERVICE_ID, SERVICE_ID, follow_symlinks=False)
        os.chown(root, 0, SERVICE_ID, follow_symlinks=False)
        root.chmod(0o710)
        _sync(root)
        os.setgroups([])
        os.setgid(SERVICE_ID)
        os.setuid(SERVICE_ID)
    elif fresh:
        _sync(root)
    info = directory.stat()
    if os.geteuid() == 0 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise BootError("Expected a private vault directory owned by the service account.")
    return directory, fresh


def volume_app(root: Path, digest: str):
    directory, fresh = _secure_directory(root)
    # Import SQLite application and native SEAL bindings only after dropping privileges.
    from .server import create_app, initialize_database

    token_file = directory / "token.sha256"
    database = directory / "vault.sqlite3"
    if fresh:
        initialize_database(directory)
        token_file.touch(mode=0o600, exist_ok=False)
        with token_file.open("wb") as stream:
            stream.write(digest.encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        _sync(directory)
    for path in directory.iterdir():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise BootError("Unsafe file on the vault volume.")
    if not token_file.is_file() or not database.is_file() or database.stat().st_size == 0:
        raise BootError("Incomplete vault. Restore the full volume.")
    if token_file.stat().st_size != 64 or not hmac.compare_digest(
        token_file.read_bytes(), digest.encode("ascii")
    ):
        raise BootError("Credential digest does not match this volume.")
    return create_app(directory)


def main():
    os.umask(0o077)
    try:
        digest, port = configuration(os.environ)
        verify_mount(Path("/proc/self/mountinfo").read_text())
        app = volume_app(MOUNT, digest)
    except BootError as exc:
        raise SystemExit(str(exc)) from None
    except (OSError, ValueError, sqlite3.Error):
        raise SystemExit("Cannot open the vault. Check the volume and its permissions.") from None

    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        workers=1,
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        server_header=False,
        ws="none",
    )


if __name__ == "__main__":
    main()
