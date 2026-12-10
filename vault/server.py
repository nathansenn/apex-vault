"""Single-tenant, ciphertext-only storage and BFV evaluation service."""

import asyncio
import base64
import hashlib
import hmac
import re
import sqlite3
import struct
from contextlib import closing
from pathlib import Path
from threading import BoundedSemaphore

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Receive, Scope, Send

from .he import INPUT_SIZE, OUTPUT_SIZE, compare, parse_input

MAX_ITEMS = 1_000
MAX_BLOCKS = 512
MAX_PAYLOAD = 1 << 30
MAX_ITEM_BLOCKS = 32
MAX_BODY = (16 << 20) + 28
MAX_META = 4096
MAX_PUT = 8 + MAX_META + MAX_ITEM_BLOCKS * INPUT_SIZE + MAX_BODY
MAX_SEARCH = 8 * INPUT_SIZE
OCTETS = "application/octet-stream"
BAD_FRAME = "Invalid encrypted request."


class _Gate:
    """Authenticate before reading the request and bound in-flight work per worker."""

    def __init__(self, app: ASGIApp, expected: bytes):
        self.app = app
        self.expected = expected
        self.requests = BoundedSemaphore(8)
        self.searches = BoundedSemaphore(1)

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def no_cache(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        async def reject(status, detail, headers=None):
            response = JSONResponse({"detail": detail}, status_code=status, headers=headers)
            await response(scope, receive, no_cache)

        path = scope["path"]
        if path == "/health" and scope["method"] == "GET":
            return await self.app(scope, receive, no_cache)

        auth = Headers(scope=scope).getlist("authorization")
        match = re.fullmatch(r"Bearer ([a-f0-9]{64})", auth[0]) if len(auth) == 1 else None
        if not match or not hmac.compare_digest(
            hashlib.sha256(match[1].encode("ascii")).digest(), self.expected
        ):
            return await reject(401, "Unauthorized.", {"WWW-Authenticate": "Bearer"})

        # Hold slots until the response finishes or the connection closes.
        if not self.requests.acquire(blocking=False):
            return await reject(429, "Service busy.", {"Retry-After": "2"})
        try:
            if path != "/v1/search":
                return await self.app(scope, receive, no_cache)
            if not self.searches.acquire(blocking=False):
                return await reject(429, "Search busy.", {"Retry-After": "2"})
            try:
                await self.app(scope, receive, no_cache)
            finally:
                self.searches.release()
        finally:
            self.requests.release()


async def _limited_body(request: Request, maximum: int) -> bytearray:
    if request.headers.get("content-encoding", "identity") != "identity":
        raise HTTPException(415, "Encoded requests are unsupported.")
    lengths = request.headers.getlist("content-length")
    size = None
    if lengths:
        if len(lengths) != 1 or not re.fullmatch("[0-9]{1,18}", lengths[0]):
            raise HTTPException(400, BAD_FRAME)
        size = int(lengths[0])
        if size > maximum:
            raise HTTPException(413, "Request too large.")
    data = bytearray()
    try:
        async with asyncio.timeout(90):
            async for chunk in request.stream():
                if len(data) + len(chunk) > maximum:
                    raise HTTPException(413, "Request too large.")
                data.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "Request timed out.") from None
    if size is not None and len(data) != size:
        raise HTTPException(400, BAD_FRAME)
    return data


def _check_id(item_id: str):
    if not re.fullmatch("[a-f0-9]{32}", item_id):
        raise HTTPException(400, "Invalid item ID.")


def _blocks(data):
    if not data or len(data) % INPUT_SIZE:
        raise ValueError("Invalid block length")
    for off in range(0, len(data), INPUT_SIZE):
        yield parse_input(bytes(data[off : off + INPUT_SIZE]))


def _store(path: Path, item_id: str, data: bytearray):
    if len(data) < 8:
        raise HTTPException(400, BAD_FRAME)
    meta_len, idx_len = struct.unpack_from(">II", data)
    if not (
        28 <= meta_len <= MAX_META
        and INPUT_SIZE <= idx_len <= MAX_ITEM_BLOCKS * INPUT_SIZE
        and 28 <= len(data) - 8 - meta_len - idx_len <= MAX_BODY
    ):
        raise HTTPException(400, BAD_FRAME)
    frame = memoryview(data)[8:]
    meta = frame[:meta_len]
    index = frame[meta_len : meta_len + idx_len]
    payload = frame[meta_len + idx_len :]
    try:
        for _ in _blocks(index):
            pass
    except ValueError:
        raise HTTPException(400, BAD_FRAME) from None

    with closing(_connect(path)) as con, con:
        # Serialize quota decisions with the insert. IDs are immutable.
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT 1 FROM items WHERE id=?", (item_id,)).fetchone():
            raise HTTPException(409, "Item already exists.")
        count, idx_total, total = con.execute(
            "SELECT count(*), coalesce(sum(length(idx)),0), "
            "coalesce(sum(length(payload)),0) FROM items"
        ).fetchone()
        if (
            count >= MAX_ITEMS
            or idx_total + idx_len > MAX_BLOCKS * INPUT_SIZE
            or total + len(payload) > MAX_PAYLOAD
        ):
            raise HTTPException(507, "Vault capacity reached.")
        con.execute(
            "INSERT INTO items(id,meta,idx,payload) VALUES(?,?,?,?)",
            (item_id, meta, index, payload),
        )


def _search(path: Path, data: bytearray):
    # Build bounded ciphertext chunks before sending headers so errors are never
    # mistaken for a successful truncated scan. A single SELECT gives a snapshot.
    try:
        queries = list(_blocks(data))
        chunks = []
        nblocks = 0
        with closing(_connect(path)) as con:
            for item_id, index in con.execute("SELECT id,idx FROM items ORDER BY id"):
                count = len(index) // INPUT_SIZE
                nblocks += count
                if not 1 <= count <= MAX_ITEM_BLOCKS or nblocks > MAX_BLOCKS:
                    raise ValueError("Invalid index")
                chunks.append(struct.pack(">16sI", bytes.fromhex(item_id), count))
                for block in _blocks(index):
                    for query in queries:
                        chunk = compare(block, query)
                        if len(chunk) != OUTPUT_SIZE:
                            raise ValueError("Invalid result")
                        chunks.append(chunk)
    except (ValueError, RuntimeError, OverflowError):
        raise HTTPException(400, BAD_FRAME) from None
    return StreamingResponse(
        iter(chunks), media_type=OCTETS, headers={"Content-Length": str(sum(map(len, chunks)))}
    )


def _connect(path):
    # Fail closed if the mounted database is absent, even after startup.
    return sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)


def initialize_database(directory: Path):
    """The only command allowed to create a new database is provisioning."""
    path = directory / "vault.sqlite3"
    path.touch(mode=0o600, exist_ok=False)
    with closing(_connect(path)) as con, con:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute(
            "CREATE TABLE items("
            "id TEXT PRIMARY KEY NOT NULL,meta BLOB NOT NULL,"
            "idx BLOB NOT NULL,payload BLOB NOT NULL)"
        )


def create_app(directory: Path) -> FastAPI:
    """Open a provisioned data directory. The server holds no vault key."""
    directory = Path(directory)
    digest = (directory / "token.sha256").read_text(encoding="ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid server credential file.")
    path = directory / "vault.sqlite3"
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("Missing vault database. Restore the full server directory.")
    with closing(_connect(path)) as con:
        con.execute("SELECT id,meta,idx,payload FROM items LIMIT 0")

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.add_middleware(_Gate, expected=bytes.fromhex(digest))

    @app.exception_handler(sqlite3.Error)
    async def db_error(request: Request, exc: sqlite3.Error):
        return JSONResponse({"detail": "Storage unavailable."}, status_code=503)

    @app.get("/health")
    async def health():
        return {"ok": True}

    @app.put("/v1/items/{item_id}")
    async def put_item(item_id: str, request: Request):
        _check_id(item_id)
        data = await _limited_body(request, MAX_PUT)
        await run_in_threadpool(_store, path, item_id, data)
        return Response(status_code=201)

    @app.get("/v1/items")
    def list_items():
        with closing(_connect(path)) as con:
            rows = con.execute("SELECT id,meta,length(idx) FROM items ORDER BY id")
            return JSONResponse(
                {
                    "items": [
                        {
                            "id": item_id,
                            "meta": base64.b64encode(meta).decode("ascii"),
                            "blocks": size // INPUT_SIZE,
                        }
                        for item_id, meta, size in rows
                    ]
                }
            )

    @app.get("/v1/items/{item_id}")
    def download(item_id: str):
        _check_id(item_id)
        with closing(_connect(path)) as con:
            row = con.execute("SELECT payload FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Item missing.")
        return Response(row[0], media_type=OCTETS)

    @app.delete("/v1/items/{item_id}")
    def delete(item_id: str):
        _check_id(item_id)
        with closing(_connect(path)) as con, con:
            if not con.execute("DELETE FROM items WHERE id=?", (item_id,)).rowcount:
                raise HTTPException(404, "Item missing.")
        return Response(status_code=204)

    @app.post("/v1/search")
    async def search(request: Request):
        data = await _limited_body(request, MAX_SEARCH)
        return await run_in_threadpool(_search, path, data)

    return app
