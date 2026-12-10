"""Trusted Python client. Only opaque IDs, a bearer credential and ciphertext cross this API."""

import base64
import json
import re
import secrets
import struct
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import he
from .indexing import MAX_BYTES, index_words, query_words
from .keys import IntegrityError, Keys, create_private, private_dir

ID = re.compile("[0-9a-f]{32}")
KEYFILE = "apex-vault.key"
BOOTSTRAP = "setup.token"
FRAME = struct.Struct(">16sI")
MAX_BLOCKS = 512


class RemoteError(Exception):
    pass


def validate_server(url: str) -> str:
    try:
        u = urlsplit(url)
        _ = u.port
        if (
            u.hostname
            and u.username is None
            and u.password is None
            and not u.fragment
            and not u.query
            and u.path in ("", "/")
            and u.scheme in ("http", "https")
            and (u.scheme == "https" or u.hostname in ("127.0.0.1", "::1"))
            and not any(ch.isspace() or ch in "\\@" for ch in url)
        ):
            return url.rstrip("/")
    except ValueError:
        pass
    raise ValueError("Use an HTTPS server origin or a numeric HTTP loopback address.")


def item_id(value: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("Invalid item ID.")
    return value


class Vault:
    def __init__(self, keys: Keys, server: str, transport=None):
        self.keys = keys
        self.server = validate_server(server)
        if keys.origin and keys.origin != self.server:
            raise IntegrityError()
        self.transport = transport

    def _request(self, method: str, path: str, limit: int, body: bytes = b"") -> bytes | bytearray:
        headers = {
            "Authorization": "Bearer " + self.keys.token,
            "Accept-Encoding": "identity",
            "Content-Type": "application/octet-stream",
        }
        deadline = time.monotonic() + 110
        try:
            with (
                httpx.Client(
                    base_url=self.server,
                    headers=headers,
                    follow_redirects=False,
                    trust_env=False,
                    timeout=httpx.Timeout(30, connect=5),
                    transport=self.transport,
                ) as client,
                client.stream(method, path, content=body) as response,
            ):
                if response.status_code != {"PUT": 201, "DELETE": 204}.get(method, 200):
                    reason = {
                        401: "The storage credential was rejected. Check your server and key backup.",
                        404: "This item is missing. Refresh the vault.",
                        409: "The server rejected a duplicate ID.",
                        413: "The encrypted upload is too large.",
                        429: "The server is busy. Try again shortly.",
                        507: "The vault has reached its storage or index limit.",
                    }.get(response.status_code, "The storage server rejected the request.")
                    raise RemoteError(reason)
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise IntegrityError()
                data = bytearray()
                for part in (
                    response.iter_raw() if not response.is_stream_consumed else [response.content]
                ):
                    if time.monotonic() > deadline:
                        raise RemoteError(
                            "Storage request timed out. Refresh before retrying changes."
                        )
                    if len(data) + len(part) > limit:
                        raise IntegrityError()
                    data.extend(part)
                return data if path == "/v1/search" else bytes(data)
        except httpx.HTTPError as exc:
            raise RemoteError(
                "Could not reach the storage server. Check its address and connection."
            ) from exc

    def put(self, title: str, body: bytes, kind: str) -> dict:
        if (
            not isinstance(title, str)
            or not 1 <= len(title) <= 255
            or not title.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in title)
        ):
            raise ValueError("Use a title of 1–255 characters without control characters.")
        if kind == "chat" and not body.decode("utf-8").strip():
            raise ValueError("Enter chat text.")
        words, scope = index_words(title, body, kind)
        rid = secrets.token_hex(16)
        item = {
            "id": rid,
            "title": title,
            "kind": kind,
            "size": len(body),
            "scope": scope,
            "created": datetime.now(UTC).isoformat(),
            "terms": len(words),
        }
        plain_meta = json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode()
        # Round up to reduce disclosure of name length. Whitespace is valid after JSON.
        meta = self.keys.seal_bytes(rid, b"metadata", plain_meta.ljust(1536, b" "))
        index = self.keys.index(words)
        encrypted = self.keys.seal_bytes(rid, b"content", body)
        packet = struct.pack(">II", len(meta), len(index)) + meta + index + encrypted
        self._request("PUT", "/v1/items/" + rid, 1024, packet)
        return item

    def get(self, rid: str) -> bytes:
        raw = self._request("GET", "/v1/items/" + item_id(rid), MAX_BYTES + 28)
        return self.keys.open_bytes(rid, b"content", raw)

    def delete(self, rid: str):
        self._request("DELETE", "/v1/items/" + item_id(rid), 1024)

    def catalog(self) -> list[dict]:
        raw = self._request("GET", "/v1/items", 4 * 1024 * 1024)
        try:
            records = json.loads(raw)["items"]
            result = []
            previous = ""
            total = 0
            for row in records:
                rid = item_id(row["id"])
                meta = base64.b64decode(row["meta"], validate=True)
                item = json.loads(self.keys.open_bytes(rid, b"metadata", meta))
                blocks = self.blocks(item)
                total += blocks
                if (
                    rid <= previous
                    or item["id"] != rid
                    or row["blocks"] != blocks
                    or not 1 <= blocks <= 32
                    or total > MAX_BLOCKS
                ):
                    raise IntegrityError()
                result.append(item)
                previous = rid
            return result
        except (TypeError, ValueError, KeyError, RecursionError) as exc:
            raise IntegrityError() from exc

    @staticmethod
    def blocks(item: dict) -> int:
        return max(1, (item["terms"] + he.WORDS_PER_BLOCK - 1) // he.WORDS_PER_BLOCK)

    def search(self, text: str) -> list[dict]:
        words = query_words(text)
        items = self.catalog()
        count = len(words)
        expected = sum(FRAME.size + self.blocks(item) * count * he.OUTPUT_SIZE for item in items)
        # Receive the entire result before any private-key operation. There is no
        # automatic selective fetch, decryption acknowledgment or retry.
        response = self._request("POST", "/v1/search", expected, self.keys.query(words))
        if len(response) != expected:
            raise IntegrityError()
        found, offset = [], 0
        for item in items:
            rid, n = FRAME.unpack_from(response, offset)
            offset += FRAME.size
            if rid.hex() != item["id"] or n != self.blocks(item):
                raise IntegrityError()
            hits = [False] * count
            for _ in range(n):
                for term in range(count):
                    end = offset + he.OUTPUT_SIZE
                    hits[term] |= self.keys.contains(bytes(response[offset:end]))
                    offset = end
            if all(hits):
                found.append(item)
        return found


def initialize(directory: Path, server: str, passphrase: str, transport=None) -> Vault:
    private_dir(directory)
    target = directory / KEYFILE
    if target.exists():
        raise ValueError("A vault key already exists. Unlock it instead.")
    setup = directory / BOOTSTRAP
    if not setup.is_file():
        raise ValueError("Setup credential is missing. Restore your key or run initialization.")
    keys = Keys.generate(setup.read_text(encoding="ascii").strip())
    wrapped = keys.wrap(passphrase)
    vault = Vault(keys, server, transport)
    if vault.catalog():
        raise ValueError("This server already holds data. Restore its original key.")
    create_private(target, wrapped)
    setup.unlink(missing_ok=True)
    return vault


def unlock(directory: Path, server: str, passphrase: str, transport=None) -> Vault:
    private_dir(directory)
    target = directory / KEYFILE
    if not target.is_file():
        raise ValueError("There is no local key. Create a vault or restore a key backup.")
    vault = Vault(Keys.unwrap(target.read_bytes(), passphrase), server, transport)
    vault.catalog()  # Check server and key association before allowing writes.
    return vault
