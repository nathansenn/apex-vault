"""Make the private client file and the server's matching digest. Stdlib only."""

import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit


def generate(url, target):
    parsed = urlsplit(url)
    if (
        not parsed.hostname
        or parsed.path not in ("", "/")
        or parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or "\\" in url
        or not url.isascii()
        or any(c.isspace() for c in url)
        or parsed.port == 0
    ):
        raise ValueError("Use the full HTTPS origin without credentials, a path or a query.")
    secret = secrets.token_hex(32)
    with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
        json.dump({"server": url.rstrip("/"), "token": secret}, file)
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Your generated HTTPS domain")
    parser.add_argument("--out", type=Path, default=Path.home() / "APEX-Vault.connection")
    args = parser.parse_args()
    try:
        digest = generate(args.origin, args.out)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print("Keep the private connection file on your device:", args.out)
    print("Set this Railway variable before the first deployment.")
    print("VAULT_TOKEN_SHA256=" + digest)
