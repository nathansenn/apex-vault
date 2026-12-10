"""All key management and decryption live on the trusted client."""

import hashlib
import hmac
import os
import re
import secrets
import tempfile
from pathlib import Path

import numpy as np
import seal
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import he

MAGIC = b"APEX-VAULT-KEY\x01"
CLOUD_MAGIC = b"APEX-VAULT-KEY\x02"
TOKEN = re.compile(r"[a-f0-9]{64}")


class IntegrityError(Exception):
    """Never send decryption failures or values back to the search server."""


def private_dir(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Expected a private directory")
    if os.name == "posix" and (path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077):
        raise ValueError(f"Please restrict {path} to your account (chmod 700)")


def create_private(path: Path, data: bytes):
    """Install one complete, mode 0600 file without replacing an earlier key."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.link(temp, path)
            if os.name == "posix":
                fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def _wrap_key(passphrase: str, salt: bytes) -> AESGCM:
    if not 14 <= len(passphrase) <= 512:
        raise ValueError("Use a passphrase of 14–512 characters.")
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    return AESGCM(kdf.derive(passphrase.encode("utf-8")))


class Keys:
    def __init__(self, token: str, root: bytes, secret):
        if not TOKEN.fullmatch(token) or len(root) != 32:
            raise ValueError("Invalid key material")
        self.origin = None
        self.token = token
        self._root = root
        self._secret = secret
        self._encoder = seal.BatchEncoder(he.CONTEXT)
        self._encrypt = seal.Encryptor(he.CONTEXT, secret)
        self._decrypt = seal.Decryptor(he.CONTEXT, secret)
        self._tag_key = self._derive(b"search")

    @classmethod
    def generate(cls, token: str):
        return cls(token, secrets.token_bytes(32), seal.KeyGenerator(he.CONTEXT).secret_key())

    def wrap(self, passphrase: str, *, origin: str | None = None) -> bytes:
        prefix = MAGIC
        origin = self.origin or origin
        if origin:
            address = origin.encode("ascii")
            if not 1 <= len(address) <= 512:
                raise ValueError("Invalid cloud origin.")
            prefix = CLOUD_MAGIC + len(address).to_bytes(2, "big") + address
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        data = bytes.fromhex(self.token) + self._root + self._secret.to_string()
        header = prefix + salt
        return header + nonce + _wrap_key(passphrase, salt).encrypt(nonce, data, header)

    @staticmethod
    def read_origin(blob: bytes) -> str | None:
        # The origin is public metadata, only trusted after unwrap authenticates it.
        if not 128 < len(blob) < 512 * 1024:
            raise IntegrityError()
        if blob.startswith(MAGIC):
            return None
        if not blob.startswith(CLOUD_MAGIC):
            raise IntegrityError()
        start = len(CLOUD_MAGIC) + 2
        n = int.from_bytes(blob[start - 2 : start], "big")
        if not 1 <= n <= 512 or start + n + 44 > len(blob):
            raise IntegrityError()
        try:
            return blob[start : start + n].decode("ascii")
        except UnicodeError:
            raise IntegrityError() from None

    @classmethod
    def unwrap(cls, blob: bytes, passphrase: str):
        origin = cls.read_origin(blob)
        offset = len(MAGIC) if origin is None else len(CLOUD_MAGIC) + 2 + len(origin)
        tail = blob[offset:]
        salt, nonce, data = tail[:16], tail[16:28], tail[28:]
        try:
            raw = _wrap_key(passphrase, salt).decrypt(nonce, data, blob[: offset + 16])
            keys = cls(raw[:32].hex(), raw[32:64], he.CONTEXT.from_secret_str(raw[64:]))
            keys.origin = origin
            return keys
        except (InvalidTag, RuntimeError, ValueError) as exc:
            raise IntegrityError() from exc

    def _derive(self, purpose: bytes) -> bytes:
        return hmac.digest(self._root, b"apex-vault/v1/" + purpose, hashlib.sha256)

    def seal_bytes(self, item_id: str, domain: bytes, plaintext: bytes) -> bytes:
        label = domain + b"/" + bytes.fromhex(item_id)
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._derive(label)).encrypt(nonce, plaintext, label)

    def open_bytes(self, item_id: str, domain: bytes, blob: bytes) -> bytes:
        label = domain + b"/" + bytes.fromhex(item_id)
        try:
            return AESGCM(self._derive(label)).decrypt(blob[:12], blob[12:], label)
        except (InvalidTag, ValueError) as exc:
            raise IntegrityError() from exc

    def _tag(self, word: str):
        fingerprint = hmac.digest(self._tag_key, word.encode("utf-8"), hashlib.sha256)[:16]
        # Mapping 0..65535 to non-zero slots reserves all-zero padding.
        return np.frombuffer(fingerprint, dtype="<u2").astype(np.uint64) + 1

    def _cipher(self, values) -> bytes:
        pt = self._encoder.encode(values)
        return self._encrypt.encrypt_symmetric(pt).to_string(he.RAW)

    def index(self, words: list[str]) -> bytes:
        if len(words) > 16384:
            raise ValueError("Too many words")
        chunks = []
        for i in range(0, max(1, len(words)), he.WORDS_PER_BLOCK):
            block = np.zeros((he.WORDS_PER_BLOCK, he.LIMBS), dtype=np.uint64)
            for row, word in enumerate(words[i : i + he.WORDS_PER_BLOCK]):
                block[row] = self._tag(word)
            chunks.append(self._cipher(block.ravel()))
        return b"".join(chunks)

    def query(self, words: list[str]) -> bytes:
        if not 1 <= len(words) <= 8:
            raise ValueError("Invalid word count")
        return b"".join(self._cipher(np.tile(self._tag(w), he.WORDS_PER_BLOCK)) for w in words)

    def contains(self, result: bytes) -> bool:
        try:
            plain = self._decrypt.decrypt(he.parse_output(result))
            slots = self._encoder.decode_uint64(plain).reshape(-1, he.LIMBS)
            return bool(np.any(np.all(slots == 0, axis=1)))
        except (RuntimeError, ValueError) as exc:
            raise IntegrityError() from exc
