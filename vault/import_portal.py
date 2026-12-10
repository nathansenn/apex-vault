"""Preview and confirm local chat imports. No plaintext export cache or spool."""

import asyncio
import hashlib
import hmac
import json
import threading

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException

from .client import RemoteError, Vault
from .importer import MAX_EXPORT_BYTES, parse_chats
from .indexing import index_words
from .keys import IntegrityError
from .server import MAX_BLOCKS, MAX_ITEMS, MAX_PAYLOAD

_MAX_UPLOAD = MAX_EXPORT_BYTES + 65536
_BAD_FORM = "Choose one chat export and review your selection."
_NEED_PREVIEW = "The export or session changed. Preview this file again."


async def _upload(request: Request, commit: bool):
    # Imported at call time so local.create_app can register these handlers.
    from .local import MemoryForm, limited

    class ImportForm(MemoryForm):
        spool_max_size = _MAX_UPLOAD + 1
        complete = False

        def on_end(self):
            self.complete = True

    if (
        request.headers.get("content-type", "").partition(";")[0].lower() != "multipart/form-data"
        or request.headers.get("content-encoding", "identity") != "identity"
    ):
        raise HTTPException(415, "Choose a multipart chat export.")
    parser = ImportForm(
        request.headers,
        limited(request, _MAX_UPLOAD),
        max_files=1,
        max_fields=2 if commit else 0,
        max_part_size=8192,
    )
    try:
        async with asyncio.timeout(90):
            form = await parser.parse()
    except TimeoutError:
        raise HTTPException(408, "Export upload timed out.") from None
    except (MultiPartException, ValueError, LookupError):
        raise HTTPException(400, _BAD_FORM) from None
    try:
        expected = {"file", "selected", "digest"} if commit else {"file"}
        upload = form.get("file")
        if (
            not parser.complete
            or set(form) != expected
            or len(form.multi_items()) != len(expected)
            or not isinstance(upload, UploadFile)
            or not upload.filename
        ):
            raise HTTPException(400, _BAD_FORM)
        raw = await upload.read(MAX_EXPORT_BYTES + 1)
        if len(raw) > MAX_EXPORT_BYTES:
            raise HTTPException(413, "Chat export exceeds 64 MiB.")
        return upload.filename, raw, form.get("digest"), form.get("selected")
    finally:
        await form.close()


def _selection(value: str, count: int) -> list[int]:
    try:
        selected = json.loads(value)
    except (ValueError, RecursionError):
        raise HTTPException(400, _BAD_FORM) from None
    if (
        not isinstance(selected, list)
        or not 1 <= len(selected) <= MAX_BLOCKS
        or any(type(i) is not int or not 0 <= i < count for i in selected)
        or len(set(selected)) != len(selected)
    ):
        raise HTTPException(400, "Select distinct chats within this vault’s capacity.")
    return selected


def _describe(chats):
    rows = []
    for index, (title, raw) in enumerate(chats):
        words, scope = index_words(title, raw, "chat")
        rows.append(
            {
                "index": index,
                "title": title,
                "size": len(raw),
                "blocks": Vault.blocks({"terms": len(words)}),
                "scope": scope,
            }
        )
    return rows


def register(app, session):
    # Bound in-flight plaintext before parsing multipart requests. Keep only a
    # generation and hashes between preview and commit, never the chat contents.
    gate = threading.Lock()
    pending = None

    def generation():
        with session.lock:
            session.expire()
            if session.vault is None:
                raise HTTPException(423, "Vault locked. Reopen the vault.")
            return session.generation

    def process(vault, epoch, name, raw, digest, selected):
        nonlocal pending

        def check_session():
            if generation() != epoch:
                raise HTTPException(423, "Vault session changed. Preview the export again.")

        check_session()
        actual = hashlib.sha256(raw).hexdigest()
        # A rename can change transcript titles or even the format parser.
        binding = (epoch, actual, hashlib.sha256(name.encode("utf-8")).digest())
        if selected is not None and (
            not digest.isascii() or not hmac.compare_digest(digest, actual) or pending != binding
        ):
            raise HTTPException(409, _NEED_PREVIEW)

        chats = parse_chats(name, raw)
        rows = _describe(chats)
        indices = None if selected is None else _selection(selected, len(rows))
        check_session()
        existing = vault.catalog()
        available = MAX_BLOCKS - sum(vault.blocks(item) for item in existing)
        if indices is None:
            pending = binding
            return {
                "total": len(rows),
                "blocks": sum(item["blocks"] for item in rows),
                "available": available,
                "partial": sum(item["scope"] == "partial" for item in rows),
                "items": rows,
                "digest": actual,
            }

        # Preflight the whole selection against fresh authenticated metadata.
        # The storage service still enforces each quota transactionally.
        if (
            len(existing) + len(indices) > MAX_ITEMS
            or sum(rows[i]["blocks"] for i in indices) > available
            or sum(item["size"] + 28 for item in existing)
            + sum(rows[i]["size"] + 28 for i in indices)
            > MAX_PAYLOAD
        ):
            raise HTTPException(409, "Insufficient capacity. Select fewer chats and try again.")

        pending = None  # Do not replay a batch after a network failure.
        saved = []
        for i in indices:
            check_session()  # An explicit lock also cancels later writes.
            title, body = chats[i]
            try:
                saved.append(vault.put(title, body, "chat"))
            except (RemoteError, IntegrityError, ValueError, RuntimeError, OSError):
                # Even a failed request may have reached storage. Never retry it.
                return {
                    "saved": len(saved),
                    "items": saved,
                    "error": "Import stopped. Refresh the vault and check saved chats before retrying.",
                }
        return {"saved": len(saved), "items": saved}

    async def handle(request, commit):
        epoch = generation()
        if not gate.acquire(blocking=False):
            raise HTTPException(409, "Another chat import is in progress.")
        try:
            fields = await _upload(request, commit)
            return await run_in_threadpool(session.use, lambda v: process(v, epoch, *fields))
        finally:
            gate.release()

    @app.post("/local/import/preview")
    async def preview(request: Request):
        return await handle(request, False)

    @app.post("/local/import/commit")
    async def commit(request: Request):
        return await handle(request, True)
