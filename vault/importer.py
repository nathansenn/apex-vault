"""Local, read-only conversion of exported chats into UTF-8 transcripts."""

from __future__ import annotations

import io
import json
import re
import stat
import struct
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path

from .indexing import MAX_BYTES

MAX_EXPORT_BYTES = 64 * 1024 * 1024
MAX_CHATS = 10_000
MAX_ZIP_MEMBERS = 20_000
_CONVERSATIONS = re.compile(r"conversations(?:-([0-9]{1,10}))?\.json", re.ASCII | re.I)
_SPACE = re.compile(r"[ \r\n\t]*")
_INVALID = "Unsupported or malformed chat export."
_TOO_LONG = "A formatted chat exceeds 16 MiB. Split the thread before importing."
_ZIP_ERROR = "Invalid or unsafe ZIP. Choose a standard ChatGPT export."


def _load(raw: bytes) -> Iterator[dict]:
    """Decode one top-level thread at a time, including large export arrays."""
    try:
        text = raw.decode("utf-8-sig")
        decoder = json.JSONDecoder()
        start = _SPACE.match(text).end()
        array = text.startswith("[", start)
        if array:
            start = _SPACE.match(text, start + 1).end()
        if not array or not text.startswith("]", start):
            while True:
                if not text.startswith("{", start):
                    raise ValueError
                thread, end = decoder.raw_decode(text, start)
                yield thread
                start = _SPACE.match(text, end).end()
                if not array or not text.startswith(",", start):
                    break
                start = _SPACE.match(text, start + 1).end()
        if array:
            if not text.startswith("]", start):
                raise ValueError
            start = _SPACE.match(text, start + 1).end()
        if start != len(text):
            raise ValueError
    except (ValueError, RecursionError):
        raise ValueError("Expected a UTF-8 JSON chat export.") from None


def _zip_json(raw: bytes) -> Iterator[bytes]:
    """Inspect names first. Never extract or decompress unrelated attachments."""
    # Bound the number of central-directory entries before ZipFile allocates
    # ZipInfo objects. A ZIP's declared entry count alone is not trustworthy.
    if raw.count(b"PK\x01\x02") > MAX_ZIP_MEMBERS:
        raise ValueError("ZIP contains too many entries.")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            shards: dict[int, zipfile.ZipInfo] = {}
            parents = set()
            remaining = MAX_EXPORT_BYTES
            for item in archive.infolist():
                name = item.filename
                parts = name.split("/")
                if (
                    not name
                    or item.header_offset < 0
                    or name != item.orig_filename
                    or "\\" in name
                    or ":" in name
                    or any(p in ("", ".", "..") for p in parts[:-1])
                    or parts[-1] in (".", "..")
                    or stat.S_ISLNK(item.external_attr >> 16)
                    or item.flag_bits & 1
                ):
                    raise ValueError(_ZIP_ERROR)
                match = _CONVERSATIONS.fullmatch(parts[-1])
                if not match:
                    continue
                order = int(match[1]) if match[1] else -1
                parents.add(tuple(parts[:-1]))
                if (
                    order in shards
                    or len(parents) > 1
                    or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                ):
                    raise ValueError(_ZIP_ERROR)
                shards[order] = item
                remaining -= item.file_size
                if remaining < 0:
                    raise ValueError("Combined conversation JSON exceeds 64 MiB.")
            if not shards:
                raise ValueError(
                    "ZIP must contain conversations.json or numbered conversation files."
                )
            if -1 in shards and len(shards) != 1:
                raise ValueError("Choose either conversations.json or numbered conversation files.")
            for key in sorted(shards):
                item = shards[key]
                with archive.open(item) as stream:
                    data = stream.read(item.file_size + 1)
                if len(data) != item.file_size:
                    raise ValueError(_ZIP_ERROR)
                yield data
    except (
        zipfile.BadZipFile,
        OSError,
        RuntimeError,
        EOFError,
        zlib.error,
        OverflowError,
        UnicodeError,
        struct.error,
        IndexError,
    ):
        raise ValueError(_ZIP_ERROR) from None


def _title(value: str) -> str:
    title = "".join(c if c.isprintable() else " " for c in value[:255])
    return title.strip() or "Untitled chat"


def _hidden(record: dict) -> bool:
    meta = record.get("metadata")
    if meta is not None and not isinstance(meta, dict):
        raise ValueError(_INVALID)
    for fields in (record, meta or {}):
        if (
            fields.get("is_visually_hidden_from_conversation")
            or fields.get("is_user_system_message")
            or fields.get("is_hidden")
            or fields.get("hidden")
            or fields.get("is_visible") is False
            or fields.get("visible") is False
            or fields.get("channel") not in (None, "final")
            or fields.get("recipient") not in (None, "all")
        ):
            return True
    return False


def _active_messages(thread: dict) -> Iterator[dict]:
    """Trace only the selected branch. Never guess a leaf or visit siblings."""
    nodes = thread["mapping"]
    cursor = thread.get("current_node")
    if not isinstance(nodes, dict) or (cursor is None and nodes):
        raise ValueError(_INVALID)
    seen = set()
    path = []
    while cursor is not None:
        if not isinstance(cursor, str) or cursor in seen:
            raise ValueError(_INVALID)
        seen.add(cursor)
        node = nodes.get(cursor)
        if not isinstance(node, dict):
            raise ValueError(_INVALID)
        message = node.get("message")
        if message is not None and not _hidden(node):
            if not isinstance(message, dict):
                raise ValueError(_INVALID)
            path.append(message)
        cursor = node.get("parent")
    yield from reversed(path)


def _turns(thread: dict) -> Iterator[tuple[str, list[str]]]:
    mapped = "mapping" in thread
    if mapped == ("messages" in thread):
        raise ValueError(_INVALID)
    if mapped:
        messages = _active_messages(thread)
    else:
        messages = thread["messages"]
        if not isinstance(messages, list):
            raise ValueError(_INVALID)

    for entry in messages:
        if not isinstance(entry, dict):
            raise ValueError(_INVALID)
        author = entry.get("author") if mapped else entry
        if not isinstance(author, dict) or not isinstance(author.get("role"), str):
            raise ValueError(_INVALID)
        role = author["role"]
        if role not in ("user", "assistant") or _hidden(entry):
            continue
        content = entry.get("content")
        if mapped:
            if not isinstance(content, dict):
                raise ValueError(_INVALID)
            if content.get("content_type") not in (None, "text", "multimodal_text"):
                continue
            parts = content.get("parts")
            if not isinstance(parts, list):
                raise ValueError(_INVALID)
            # An attachment object can contain its own text or URL. Ignore it.
            strings = [part for part in parts if isinstance(part, str)]
        elif isinstance(content, str):
            strings = [content]
        else:
            raise ValueError(_INVALID)
        if any(part.strip() for part in strings):
            yield role, strings


def _transcript(thread: dict) -> tuple[str, bytes]:
    if not isinstance(thread, dict):
        raise ValueError(_INVALID)
    title = thread.get("title")
    if title is not None and not isinstance(title, str):
        raise ValueError(_INVALID)
    result = bytearray()
    for role, parts in _turns(thread):
        if result:
            result.extend(b"\n\n")
        result.extend(b"User: " if role == "user" else b"Assistant: ")
        for i, part in enumerate(parts):
            if i:
                result.extend(b"\n")
            if len(result) + len(part) > MAX_BYTES:
                raise ValueError(_TOO_LONG)
            try:
                encoded = part.encode("utf-8")
            except UnicodeError:
                raise ValueError(_INVALID) from None
            if len(result) + len(encoded) > MAX_BYTES:
                raise ValueError(_TOO_LONG)
            result.extend(encoded)
    return _title(title or ""), bytes(result)


def parse_chats(filename: str, raw: bytes) -> list[tuple[str, bytes]]:
    """Validate every chat in memory before any caller can begin importing."""
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Chat export exceeds 64 MiB.")
    name = filename.replace("\\", "/").split("/")[-1]
    ext = Path(name).suffix.lower()
    if ext in (".txt", ".md"):
        body = raw.removeprefix(b"\xef\xbb\xbf")
        if len(body) > MAX_BYTES:
            raise ValueError(_TOO_LONG)
        try:
            text = body.decode("utf-8")
        except UnicodeError:
            raise ValueError("Choose a UTF-8 text or Markdown transcript.") from None
        if "\x00" in text:
            raise ValueError("Choose a UTF-8 text or Markdown transcript.")
        return [(_title(Path(name).stem), body)] if text.strip() else []
    if ext not in (".zip", ".json"):
        raise ValueError("Choose a JSON, ZIP, TXT or Markdown (.md) export.")

    transcripts = []
    for document in _zip_json(raw) if ext == ".zip" else (raw,):
        for thread in _load(document):
            title, body = _transcript(thread)
            if body:
                if len(transcripts) >= MAX_CHATS:
                    raise ValueError("Split the export into groups of up to 10,000 chats.")
                transcripts.append((title, body))
    return transcripts


def iter_chats(path: Path) -> Iterator[tuple[str, bytes]]:
    """Validate the entire export before yielding any nonempty transcripts."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_EXPORT_BYTES + 1)
    except (OSError, ValueError):
        raise ValueError("Could not read the chat export.") from None
    yield from parse_chats(path.name, raw)
