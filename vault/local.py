"""Trusted, loopback-only application for a single interactive session."""

import asyncio
import hmac
import json
import threading
import time
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from .client import KEYFILE, RemoteError, initialize, unlock, validate_server
from .indexing import MAX_BYTES
from .keys import TOKEN, IntegrityError, private_dir
from .pairing import check_new_connection, finish_pairing, load_origin

IDLE_SECONDS = 900
UI = Path(__file__).parent / "ui"
MAX_UPLOAD = MAX_BYTES + 65536


class MemoryForm(MultiPartParser):
    # Set the spool threshold above the entire request limit. The usual
    # UploadFile default would write large plaintext uploads to a temp file.
    spool_max_size = MAX_UPLOAD + 1


async def limited(request, limit):
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(413, "Request too large.")
        yield chunk


async def fields(request, limit, *names):
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(415, "Expected JSON.")
    try:
        data = json.loads(b"".join([part async for part in limited(request, limit)]))
        if not isinstance(data, dict) or set(data) != set(names):
            raise ValueError
        if any(not isinstance(data[k], str) for k in names):
            raise ValueError
        for value in data.values():
            value.encode("utf-8")
        return tuple(data[k] for k in names)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid request.") from None


class Session:
    def __init__(self, directory, server, transport, cloud=False):
        self.directory = directory
        self.cloud = cloud
        self.pending = None
        self.server = server
        self.transport = transport
        self.lock = threading.RLock()
        self.operation = threading.Lock()
        self.generation = 0
        self.vault = None
        self.last = 0.0

    def expire(self):
        with self.lock:
            if (
                self.vault is not None or self.pending is not None
            ) and time.monotonic() - self.last >= IDLE_SECONDS:
                self.generation += 1
                self.vault = self.pending = None
                if self.cloud and not (self.directory / KEYFILE).exists():
                    self.server = ""

    def state(self):
        with self.lock:
            self.expire()
            return {
                "initialized": (self.directory / KEYFILE).exists(),
                "unlocked": self.vault is not None,
                "server": self.server,
                "needs_setup": self.cloud
                and self.pending is None
                and not (self.directory / KEYFILE).exists(),
            }

    def connect(self, server, token):
        if not self.cloud:
            raise HTTPException(404, "Use the cloud portal to connect.")
        if not self.operation.acquire(blocking=False):
            raise HTTPException(409, "Another operation is in progress.")
        try:
            with self.lock:
                if self.vault or (self.directory / KEYFILE).exists():
                    raise HTTPException(409, "This portal already has a key.")
                generation = self.generation
            pending = check_new_connection(server, token, self.transport)
            with self.lock:
                if generation != self.generation:
                    raise HTTPException(423, "The portal locked during setup.")
                self.pending = pending
                self.generation += 1
                self.server = pending.server
                self.last = time.monotonic()
                return self.state()
        finally:
            self.operation.release()

    def open(self, create, passphrase):
        with self.lock:
            self.expire()
            generation = self.generation
            pending = self.pending
            if self.cloud and create and not pending:
                raise HTTPException(409, "Reopen the portal to pair with your cloud first.")
            if self.vault is not None:
                raise HTTPException(409, "Already unlocked. Reload this page.")
        if not self.operation.acquire(blocking=False):
            raise HTTPException(409, "Another operation is still in progress.")
        try:
            try:
                if create and self.cloud:
                    vault = finish_pairing(self.directory, pending, passphrase)
                else:
                    vault = (initialize if create else unlock)(
                        self.directory, self.server, passphrase, self.transport
                    )
            except IntegrityError:
                raise HTTPException(
                    401, "The passphrase or vault key could not be verified."
                ) from None
            with self.lock:
                if self.generation != generation:
                    raise HTTPException(423, "Vault locked. Reopen the vault.")
                self.pending = None
                self.vault = vault
                self.last = time.monotonic()
                return self.state()
        finally:
            self.operation.release()

    def close(self):
        with self.lock:
            self.generation += 1
            self.vault = self.pending = None
            if self.cloud and not (self.directory / KEYFILE).exists():
                self.server = ""
            return self.state()

    def use(self, action):
        # Serialize crypto operations, but allow an explicit or idle lock to
        # invalidate an outstanding request while it is waiting for storage.
        with self.lock:
            self.expire()
            active = self.vault
            if active is None:
                raise HTTPException(423, "Vault locked. Enter your passphrase to continue.")
        if not self.operation.acquire(blocking=False):
            raise HTTPException(409, "Another operation is still in progress.")
        try:
            with self.lock:
                if self.vault is not active:
                    raise HTTPException(423, "Vault locked.")
            reply = action(active)
            with self.lock:
                self.expire()
                if self.vault is not active:
                    raise HTTPException(423, "Vault locked.")
                self.last = time.monotonic()
                return reply
        finally:
            self.operation.release()


def create_app(directory: Path, server: str | None, secret: str, port: int, transport=None):
    private_dir(directory)
    session = Session(
        directory,
        load_origin(directory) if server is None else validate_server(server),
        transport,
        cloud=server is None,
    )
    if not TOKEN.fullmatch(secret):
        raise ValueError("Invalid session credential")
    host = "127.0.0.1:" + str(port)
    origin = "http://" + host

    @asynccontextmanager
    async def lifespan(app):
        async def timer():
            while True:
                await asyncio.sleep(5)
                await run_in_threadpool(session.expire)

        task = asyncio.create_task(timer())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            session.close()

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        headers = request.headers
        valid = (
            headers.get("host") == host
            and headers.get("origin", origin) == origin
            and headers.get("sec-fetch-site", "none") in {"none", "same-origin"}
        )
        if request.url.path.startswith("/local"):
            key = headers.get("x-vault-client", "")
            valid = valid and key.isascii() and hmac.compare_digest(key, secret)
        if not valid:
            response = JSONResponse({"detail": "Reopen the private link from the terminal."}, 403)
        else:
            response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Content-Security-Policy": (
                    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                ),
            }
        )
        return response

    @app.exception_handler(RemoteError)
    async def remote_failure(request, exc):
        return JSONResponse({"detail": str(exc)}, 502)

    @app.exception_handler(IntegrityError)
    async def verification_failure(request, exc):
        return JSONResponse(
            {"detail": "Verification failed. Refresh and check the storage server."}, 502
        )

    @app.exception_handler(ValueError)
    async def validation_failure(request, exc):
        detail = "Invalid text." if isinstance(exc, UnicodeError) else str(exc)
        return JSONResponse({"detail": detail}, 400)

    @app.exception_handler(OSError)
    async def local_failure(request, exc):
        return JSONResponse(
            {"detail": "Cannot access the local key file. Check its permissions."}, 500
        )

    @app.get("/")
    def page():
        return FileResponse(UI / "index.html")

    @app.get("/app.js")
    def scripts():
        return FileResponse(UI / "app.js", media_type="text/javascript")

    @app.get("/styles.css")
    def styles():
        return FileResponse(UI / "styles.css")

    @app.get("/local/state")
    def state():
        return session.state()

    @app.post("/local/connect")
    async def connect(request: Request):
        url, token = await fields(request, 4096, "server", "token")
        return await run_in_threadpool(session.connect, url, token)

    @app.post("/local/create")
    @app.post("/local/unlock")
    async def enter(request: Request):
        (password,) = await fields(request, 8192, "passphrase")
        return await run_in_threadpool(session.open, request.url.path == "/local/create", password)

    @app.post("/local/lock")
    def lock():
        return session.close()

    @app.get("/local/backup")
    def backup():
        content = session.use(lambda v: (directory / KEYFILE).read_bytes())
        return Response(
            content,
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="apex-vault.key"'},
        )

    def listing(query=None):
        start = time.monotonic()
        items = session.use(lambda v: v.catalog() if query is None else v.search(query))
        items.sort(key=lambda item: item["created"], reverse=True)
        return {"items": items, "elapsed_ms": round((time.monotonic() - start) * 1000, 1)}

    @app.get("/local/items")
    def items():
        return listing()

    @app.post("/local/search")
    async def search(request: Request):
        (query,) = await fields(request, 8192, "query")
        return await run_in_threadpool(listing, query)

    @app.post("/local/chat")
    async def chat(request: Request):
        title, body = await fields(request, 2 * MAX_BYTES + 65536, "title", "body")
        raw = body.encode()
        if len(raw) > MAX_BYTES:
            raise HTTPException(413, "Chat exceeds 16 MiB.")
        return await run_in_threadpool(session.use, lambda v: v.put(title, raw, "chat"))

    @app.post("/local/file")
    async def upload(request: Request):
        if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
            raise HTTPException(415, "Expected a multipart file.")
        try:
            parser = MemoryForm(
                request.headers, limited(request, MAX_UPLOAD), max_files=1, max_fields=0
            )
            form = await parser.parse()
        except (MultiPartException, ValueError):
            raise HTTPException(400, "Invalid file upload.") from None
        try:
            file = form.get("file")
            if not isinstance(file, UploadFile) or not file.filename:
                raise HTTPException(400, "Choose one file.")
            name = file.filename.replace("\\", "/").split("/")[-1]
            body = await file.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise HTTPException(413, "File exceeds 16 MiB.")
        finally:
            await form.close()
        return await run_in_threadpool(session.use, lambda v: v.put(name, body, "file"))

    @app.get("/local/items/{rid}")
    def read(rid: str):
        return Response(
            session.use(lambda v: v.get(rid)),
            media_type="application/octet-stream",
            headers={"Content-Disposition": "attachment"},
        )

    @app.delete("/local/items/{rid}")
    def delete(rid: str):
        session.use(lambda v: v.delete(rid))
        return {"deleted": True}

    from .import_portal import register

    register(app, session)
    return app
