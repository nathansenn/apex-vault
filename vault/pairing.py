"""Provision an HTTPS-only cloud connection without writing a plaintext setup token."""

from pathlib import Path
from urllib.parse import urlsplit

from .client import KEYFILE, Vault, validate_server
from .keys import TOKEN, IntegrityError, Keys, create_private


def cloud_origin(value: str) -> str:
    if not value.isascii() or len(value) > 512 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("Enter the full HTTPS origin from your Railway domain.")
    origin = validate_server(value)
    parsed = urlsplit(origin)
    if (
        not origin.startswith("https://")
        or parsed.scheme != "https"
        or "?" in origin
        or "#" in origin
        or "%" in origin
        or parsed.port == 0
        or origin.endswith(":")
    ):
        raise ValueError("Connect to an HTTPS storage domain without a path.")
    return origin


def load_origin(directory: Path) -> str:
    key = directory / KEYFILE
    if not key.is_file():
        return ""
    origin = Keys.read_origin(key.read_bytes())
    if not origin:
        raise ValueError(
            "This is an offline key. Use the local launcher or a separate cloud folder."
        )
    # No request occurs until the authenticated header is verified at unlock.
    return cloud_origin(origin)


def check_new_connection(origin: str, token: str, transport=None) -> Vault:
    server = cloud_origin(origin)
    if not TOKEN.fullmatch(token):
        raise ValueError("Use the 64-character token from your private connection file.")
    pending = Vault(Keys.generate(token), server, transport)
    require_empty(pending)
    return pending


def require_empty(vault: Vault):
    try:
        if not vault.catalog():
            return
    except IntegrityError:
        pass
    raise ValueError("This storage may already contain data. Restore your original key backup.")


def finish_pairing(directory: Path, pending: Vault, passphrase: str) -> Vault:
    target = directory / KEYFILE
    if target.exists():
        raise ValueError("This device already has a key. Reopen the portal to unlock it.")
    blob = pending.keys.wrap(passphrase, origin=pending.server)
    require_empty(pending)
    create_private(target, blob)
    return pending
