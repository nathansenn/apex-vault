"""Exercise trusted client, storage, backups and BFV via the real ASGI handlers."""

import json
import secrets
import sqlite3
from contextlib import contextmanager

import httpx
import pytest
from fastapi.testclient import TestClient

from vault import cli, client, he, local, server
from vault.keys import IntegrityError, Keys

PASSWORD = "distinctive example only 734951"
ORIGIN = "http://127.0.0.1:8765"
REMOTE = "https://store.example"


@contextmanager
def storage(path, traffic, alter=None):
    with TestClient(server.create_app(path)) as remote:

        def send(request):
            assert request.url.host == "store.example"
            buf = request.read()
            resp = remote.request(
                request.method,
                request.url.path,
                headers={"Authorization": request.headers["authorization"]},
                content=buf,
            )
            traffic.append((request.method, request.url.path, buf, resp.content))
            data = alter(request.url.path, resp.content) if alter else resp.content
            return httpx.Response(resp.status_code, content=data)

        yield httpx.MockTransport(send)


@contextmanager
def browser(home, traffic):
    with storage(home / "server", traffic) as transport:
        secret = secrets.token_hex(32)
        app = local.create_app(home / "client", REMOTE, secret, 8765, transport)
        with TestClient(app, base_url=ORIGIN, headers={"X-Vault-Client": secret}) as ui:
            yield ui


@pytest.fixture
def home(tmp_path):
    d = tmp_path / "account"
    cli.provision(d)
    return d


def test_workflow_creates_no_plaintext_on_storage(home, tmp_path, monkeypatch):
    traffic = []
    phrase = {"passphrase": PASSWORD}
    title = "Private plans for orbital hatch"
    text = "I checked the heliotrope bearing. Café."
    with browser(home, traffic) as ui:
        assert ui.get("/local/items").status_code == 423
        assert ui.post("/local/create", json=phrase).json()["unlocked"]
        assert not (home / "client/setup.token").exists()
        key = ui.get("/local/backup").content
        assert key == (home / "client/apex-vault.key").read_bytes()
        assert PASSWORD.encode() not in key
        chat = ui.post("/local/chat", json={"title": title, "body": text}).json()
        file = ui.post("/local/file", files={"file": ("Private-drive.md", b"bearing 007")}).json()
        blob = ui.post(
            "/local/file", files={"file": ("Bearing-model.bin", b"\xff\0heliotrope")}
        ).json()
        assert chat["scope"] == file["scope"] == "text"
        assert blob["scope"] == "title"
        assert len(ui.get("/local/items").json()["items"]) == 3

        def search(q):
            before = len(traffic)
            r = ui.post("/local/search", json={"query": q})
            assert r.status_code == 200
            assert [part[1] for part in traffic[before:]] == ["/v1/items", "/v1/search"]
            return {item["id"] for item in r.json()["items"]}

        assert search("HELIOTROPE Café") == {chat["id"]}
        assert search("bearing") == {chat["id"], file["id"], blob["id"]}
        assert search("model") == {blob["id"]}
        assert search("bear") == set()
        assert search("bearing private") == {chat["id"], file["id"]}
        assert search("bearing") == {chat["id"], file["id"], blob["id"]}
        assert search("heliotrope") == {chat["id"]}
        requests = [r for r in traffic if r[1] == "/v1/search" and len(r[2]) == he.INPUT_SIZE]
        assert len({row[2] for row in requests}) == len(requests)
        assert len({len(row[3]) for row in requests}) == 1
        for token in [title, "heliotrope", "Private-drive", PASSWORD, "HELIOTROPE"]:
            for _, path, request, response in traffic:
                assert token.encode() not in path.encode() + request + response
            for path in (home / "server").glob("*"):
                assert token.encode() not in path.read_bytes()
        assert ui.post("/local/lock").status_code == 200
        assert ui.get("/local/backup").status_code == 423
        invalid = ui.post("/local/unlock", json={"passphrase": PASSWORD + "x"})
        assert invalid.status_code == 401
        assert PASSWORD not in invalid.text
        assert ui.post("/local/unlock", json=phrase).json()["unlocked"]
        assert ui.get("/local/items/" + blob["id"]).content == b"\xff\0heliotrope"
        assert ui.delete("/local/items/" + blob["id"]).json()["deleted"]
        assert not search("model")
        assert ui.get("/local/items/" + chat["id"]).content == text.encode()

    recovered = tmp_path / "restored"
    cli.snapshot(home / "server", recovered / "server")
    source = tmp_path / "external.key"
    source.write_bytes(key)
    monkeypatch.setattr(cli, "password", lambda: PASSWORD)
    cli.restore(recovered / "client", source)
    with pytest.raises(ValueError):
        cli.restore(recovered / "client", source)
    with browser(recovered, []) as restored:
        assert restored.post("/local/unlock", json=phrase).json()["unlocked"]
        assert restored.get("/local/items/" + chat["id"]).content == text.encode()
        assert restored.post("/local/search", json={"query": "café"}).json()["items"] == [chat]


def test_loopback_security_and_lock(home, monkeypatch):
    with browser(home, []) as ui:
        assert "frame-ancestors 'none'" in ui.get("/").headers["Content-Security-Policy"]
        for headers in [
            {"host": "other.example"},
            {"origin": "https://untrusted.example"},
            {"sec-fetch-site": "cross-site"},
            {"x-vault-client": "wrong"},
        ]:
            assert ui.get("/local/state", headers=headers).status_code == 403
        assert ui.post("/local/create", json={"passphrase": "short"}).status_code == 400
        assert ui.post("/local/create", json={"passphrase": PASSWORD}).status_code == 200
        assert ui.post("/local/search", json={"query": "one two 3 4 5 6 7 8 9"}).status_code == 400
        assert ui.post("/local/chat", json={"title": "", "body": "bad"}).status_code == 400
        assert ui.post("/local/chat", json={"title": "x", "body": "   "}).status_code == 400
        monkeypatch.setattr(local, "IDLE_SECONDS", 0)
        assert ui.get("/local/items").status_code == 423
        assert not ui.get("/local/state").json()["unlocked"]


def test_multiple_blocks_and_server_tampering(home):
    with storage(home / "server", []) as t:
        v = client.initialize(home / "client", REMOTE, PASSWORD, t)
        body = " ".join(f"term{i}" for i in range(1100)).encode()
        item = v.put("Reference", body, "file")
        rid = item["id"]
        assert v.search("term0 term1099 term512 term512") == [item]
        assert not v.search("term1 unknown")
        assert v.get(rid) == body
    for replacement in [
        lambda x: x[:-1],
        lambda x: bytes(16) + x[16:],
        lambda x: x[:20] + bytes(he.OUTPUT_SIZE) + x[20 + he.OUTPUT_SIZE :],
    ]:
        with (
            storage(
                home / "server",
                [],
                lambda p, b, replace=replacement: replace(b) if p == "/v1/search" else b,
            ) as t,
            pytest.raises(IntegrityError),
        ):
            client.Vault(v.keys, REMOTE, t).search("term1")
    with sqlite3.connect(home / "server" / "vault.sqlite3") as db:
        db.execute("UPDATE items SET payload=zeroblob(40), meta=zeroblob(40)")
    with storage(home / "server", []) as t:
        broken = client.Vault(v.keys, REMOTE, t)
        with pytest.raises(IntegrityError):
            broken.catalog()
        with pytest.raises(IntegrityError):
            broken.get(rid)


def test_index_boundaries_and_wire_guards():
    k = Keys.generate(secrets.token_hex(32))
    words = [f"test{i}" for i in range(512)]
    index = k.index(words)
    assert index != k.index(words)
    for word in [words[0], words[255], words[256], words[-1], "absent"]:
        encrypted = k.query([word])
        r = he.compare(he.parse_input(index), he.parse_input(encrypted))
        assert k.contains(r) == (word in words)
        with pytest.raises(ValueError):
            he.parse_input(r)
    for off in [0, 5, 8, 16, 48, 57, 89, 105]:
        bad = bytearray(index)
        bad[off] ^= 0x4
        with pytest.raises(ValueError):
            he.parse_input(bytes(bad))
    with pytest.raises(ValueError):
        he.parse_input(index[:-8] + b"\xff" * 8)
    with pytest.raises(ValueError):
        he.parse_input(index[:113] + bytes(len(index) - 113))


def test_key_domains():
    k = Keys.generate(secrets.token_hex(32))
    blob = k.seal_bytes("1" * 32, b"metadata", b"secret")
    assert k.open_bytes("1" * 32, b"metadata", blob) == b"secret"
    with pytest.raises(IntegrityError):
        k.open_bytes("2" * 32, b"metadata", blob)
    with pytest.raises(IntegrityError):
        k.open_bytes("1" * 32, b"content", blob)
    with pytest.raises(IntegrityError):
        Keys.unwrap(k.wrap(PASSWORD)[:-1], PASSWORD)


def test_urls_and_redirects():
    for uri in [
        "http://example.org",
        "http://127.0.0.1@example.org",
        "https://u:p@example.org",
        "file:///a",
        "http://127.0.0.1:bad",
        "http://127.0.0.1:80/a",
        "https://x/?q=x",
    ]:
        with pytest.raises(ValueError):
            client.validate_server(uri)
    assert client.validate_server("https://example.org/") == "https://example.org"
    k = Keys.generate(secrets.token_hex(32))

    def fake(req):
        assert req.url.host == "store.example"
        return httpx.Response(307, headers={"Location": "https://other.example"})

    with pytest.raises(client.RemoteError):
        client.Vault(k, REMOTE, httpx.MockTransport(fake)).catalog()


def test_export_import_dry_run_and_validation(tmp_path, capsys):
    from types import SimpleNamespace

    path = tmp_path / "export.json"
    path.write_text(
        json.dumps([{"title": "meeting", "messages": [{"role": "user", "content": "sample"}]}])
    )
    cli.import_chats(SimpleNamespace(file=path, dry_run=True))
    out = capsys.readouterr().out
    assert "Chats 1" in out and "sample" not in out


def test_lock_revokes_outstanding_response(tmp_path):
    import time
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from fastapi import HTTPException

    held, release = Event(), Event()
    s = local.Session(tmp_path, REMOTE, None)
    s.vault = object()
    s.last = time.monotonic()

    def operation(_):
        held.set()
        assert release.wait(3)
        return "should never reach the UI"

    with ThreadPoolExecutor() as pool:
        job = pool.submit(s.use, operation)
        assert held.wait(1)
        try:
            assert s.close()["unlocked"] is False
        finally:
            release.set()
        with pytest.raises(HTTPException) as err:
            job.result(timeout=1)
        assert err.value.status_code == 423


def test_missing_db_never_creates_an_empty_vault(home):
    directory = home / "server"
    path = directory / "vault.sqlite3"
    path.rename(directory / "original")
    with pytest.raises(ValueError):
        server.create_app(directory)
    assert not path.exists()


def test_write_needs_created_reply():
    def fake(req):
        return httpx.Response(200, content=b"proxy")

    v = client.Vault(Keys.generate(secrets.token_hex(32)), REMOTE, httpx.MockTransport(fake))
    with pytest.raises(client.RemoteError):
        v.put("Image", b"abc", "file")
