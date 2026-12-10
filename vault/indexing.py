"""Client-side word extraction. The server never needs this module."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from itertools import chain

MAX_BYTES = 16 * 1024 * 1024
MAX_TERMS = 16_384
MAX_QUERY_CHARS = 512
MAX_QUERY_TERMS = 8

_WORD = re.compile(r"[^\W_]+")  # Unicode alphanumeric, without underscores.
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f]")
_BLOCK = 8192
# Allow for compatibility expansions while bounding working memory on long runs.
_MAX_WORD = MAX_QUERY_CHARS * 18
_MAX_INDEX_CHARS = 2 * 1024 * 1024


class _CombiningRun(ValueError):
    """No safe normalization boundary in the working window."""


def _blocks(text: str) -> Iterator[str]:
    """Normalize in bounded blocks without separating a base and its marks."""
    start = 0
    while start < len(text):
        end = min(start + _BLOCK, len(text))
        if end < len(text):
            # Split before a starter. Compatibility decomposition can introduce
            # marks, and Hangul V/T jamo can compose with a preceding syllable.
            while end > start + _BLOCK // 2:
                lead = unicodedata.normalize("NFKD", text[end])[0]
                if not unicodedata.category(lead).startswith("M") and not (
                    "\u1161" <= lead <= "\u11c2"
                ):
                    break
                end -= 1
            else:
                raise _CombiningRun("Excessive combining marks.")
        yield unicodedata.normalize("NFKC", text[start:end]).casefold()
        start = end


def tokenize(text: str) -> Iterator[str]:
    """Yield whole words. Omit runs too long for any supported query."""
    for word in _index_tokens(text):
        if word is not None:
            yield word


def _index_tokens(text: str) -> Iterator[str | None]:
    """Signal an unindexable word with None, never a partial word."""
    tail = ""
    for block in _blocks(text):
        fragment = tail + block
        tail = ""
        for match in _WORD.finditer(fragment):
            word = match[0]
            if match.end() == len(fragment):
                # Retain one extra character so an overlong run can never
                # turn into an indexed prefix or suffix on the next block.
                tail = word[: _MAX_WORD + 1]
            else:
                yield word if len(word) <= _MAX_WORD else None
    if tail:
        yield tail if len(tail) <= _MAX_WORD else None


def query_words(text: str) -> list[str]:
    """Return one to eight distinct terms, in first-occurrence order."""
    if not isinstance(text, str) or len(text) > MAX_QUERY_CHARS:
        raise ValueError(f"Search must be at most {MAX_QUERY_CHARS} characters.")
    words = list(dict.fromkeys(tokenize(text)))
    if not 1 <= len(words) <= MAX_QUERY_TERMS:
        raise ValueError(f"Search for 1 to {MAX_QUERY_TERMS} distinct words.")
    return words


def index_words(title: str, body: bytes, kind: str) -> tuple[list[str], str]:
    """Return ordered unique terms and the coverage visible to the user."""
    if kind not in ("file", "chat"):
        raise ValueError("Expected a file or chat.")
    if len(body) > MAX_BYTES:
        raise ValueError("Content exceeds 16 MiB.")

    scope = "text"
    try:
        content = body.decode("utf-8")
    except UnicodeDecodeError:
        if kind == "chat":
            raise ValueError("Chat text must be UTF-8.") from None
        content, scope = "", "title"
    if kind == "file" and _CONTROL.search(content):
        content, scope = "", "title"

    seen: dict[str, None] = {}
    remaining = _MAX_INDEX_CHARS
    try:
        for word in chain(_index_tokens(title), _index_tokens(content)):
            if word is None:
                scope = "partial"
                continue
            if word in seen:
                continue
            if len(seen) == MAX_TERMS or len(word) > remaining:
                scope = "partial"
                break
            seen[word] = None
            remaining -= len(word)
    except _CombiningRun:
        scope = "partial"
    return list(seen), scope
