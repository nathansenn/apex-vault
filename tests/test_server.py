"""Storage protocol tests using real BFV ciphertexts and temporary vaults."""

import base64
import hashlib
import secrets
import struct
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from fastapi.testclient import TestClient

from vault import server
from vault.keys import Keys


@pytest.fixture
def token(tmp_path):
    token = secrets.token_hex(32)
    (tmp_path / "token.sha256").write_text(hashlib.sha256(token.encode()).hexdigest() + "\n")
    server.initialize_database(tmp_path)
    return token


@pytest.fixture
def http(tmp_path, token):
    with TestClient(
        server.create_app(tmp_path), headers={"Authorization": "Bearer " + token}
    ) as client:
        yield client


@pytest.fixture
def keys(token):
    return Keys.generate(token)


ITEM_A = "/v1/items/" + "a" * 32
ITEM_B = "/v1/items/" + "b" * 32
SEARCH = "/v1/search"
CATALOG = "/v1/items"


def pack(index, meta=b"m" * 28, payload=b"p" * 28):
    return struct.pack(">II", len(meta), len(index)) + meta + index + payload


def test_fail_closed_credentials(tmp_path):
    with pytest.raises(FileNotFoundError):
        server.create_app(tmp_path)
    (tmp_path / "token.sha256").write_text("not a digest")
    with pytest.raises(ValueError):
        server.create_app(tmp_path)


def test_auth_before_parsing_and_no_docs(http, token):
    assert http.get("/docs").status_code == http.get("/openapi.json").status_code == 404
    del http.headers["authorization"]
    assert http.get("/health").status_code == 200
    for method, route in [
        ("get", CATALOG),
        ("get", ITEM_A),
        ("delete", ITEM_A),
        ("post", SEARCH),
        ("put", ITEM_A),
        ("put", "/v1/items/bad"),
    ]:
        response = http.request(method, route)
        assert response.status_code == 401
        assert response.headers["Cache-Control"] == "no-store"
        assert "access-control-allow-origin" not in response.headers
    for bad in ["", token, "Bearer " + secrets.token_hex(32), "Bearer " + token + "0"]:
        assert http.get(CATALOG, headers={"Authorization": bad}).status_code == 401
    dup = [("Authorization", "Bearer " + token)] * 2
    assert http.get(CATALOG, headers=dup).status_code == 401


def test_encrypted_crud_reopen(http, keys, tmp_path, token):
    meta = keys.seal_bytes("a" * 32, b"meta", b"example private title")
    payload = keys.seal_bytes("a" * 32, b"body", b"confidential notes")
    item = pack(keys.index(["confidential", "notes"]), meta, payload)
    assert http.put(ITEM_A, content=item).status_code == 201
    assert http.put(ITEM_A, content=pack(keys.index([]))).status_code == 409
    with TestClient(
        server.create_app(tmp_path), headers={"Authorization": "Bearer " + token}
    ) as other:
        listing = other.get(CATALOG)
        assert listing.json() == {
            "items": [{"id": "a" * 32, "meta": base64.b64encode(meta).decode(), "blocks": 1}]
        }
        response = other.get(ITEM_A)
        assert response.headers["content-type"] == "application/octet-stream"
        assert response.headers["cache-control"] == "no-store"
        assert response.content == payload
        for path in tmp_path.glob("vault.sqlite3*"):
            for secret in [b"confidential notes", b"example private title", token.encode()]:
                assert secret not in path.read_bytes()
        assert other.delete(ITEM_A).status_code == 204
    assert http.get(ITEM_A).status_code == http.delete(ITEM_A).status_code == 404
    assert http.get(CATALOG).json() == {"items": []}


def test_full_scan_block_major_query_minor(http, keys):
    query = keys.query(["early", "late", "absent"])
    assert http.post(SEARCH, content=query).content == b""
    index_a = keys.index(["early"] + [str(i) for i in range(511)] + ["late"])
    assert http.put(ITEM_B, content=pack(keys.index(["other"]))).status_code == 201
    assert http.put(ITEM_A, content=pack(index_a)).status_code == 201
    assert [x["blocks"] for x in http.get(CATALOG).json()["items"]] == [2, 1]
    response = http.post(SEARCH, content=query)
    assert response.status_code == 200
    assert response.headers["content-type"] == server.OCTETS
    assert int(response.headers["content-length"]) == len(response.content)
    offset = 0
    for name, expected in [
        ("a", [[True, False, False], [False, True, False]]),
        ("b", [[False, False, False]]),
    ]:
        ident, count = struct.unpack_from(">16sI", response.content, offset)
        assert ident.hex() == name * 32 and count == len(expected)
        offset += 20
        for row in expected:
            for matched in row:
                assert (
                    keys.contains(response.content[offset : offset + server.OUTPUT_SIZE]) is matched
                )
                offset += server.OUTPUT_SIZE
    assert offset == len(response.content)
    repeated = http.post(SEARCH, content=query).content
    assert len(repeated) == len(response.content) and repeated != response.content


def test_bad_frames_and_ids(http, keys, monkeypatch):
    idx = keys.index(["a"])
    for route in ["/v1/items/xx", "/v1/items/" + "A" * 32, "/v1/items/" + "1" * 33]:
        assert http.put(route, content=pack(idx)).status_code == 400
    for data in [
        b"",
        b"junk",
        pack(idx, meta=b"a" * 27),
        pack(idx, payload=b"x" * 27),
        pack(idx, meta=b"z" * 4097),
        pack(b""),
        pack(idx[1:]),
        pack(idx + b"!"),
        pack(b"x" * len(idx)),
        pack(idx + b"x" * len(idx)),
        pack(idx * 33),
    ]:
        assert http.put(ITEM_A, content=data).status_code == 400
    assert http.get(CATALOG).json() == {"items": []}
    for data in [b"", b"0" * server.INPUT_SIZE, idx + b"!"]:
        assert http.post(SEARCH, content=data).status_code == 400
    assert http.post(SEARCH, content=idx * 9).status_code == 413
    assert http.post(SEARCH, headers={"content-encoding": "gzip"}, content=idx).status_code == 415
    monkeypatch.setattr(server, "MAX_PUT", 100)
    assert http.put(ITEM_A, content=iter([b"x" * 60, b"y" * 60])).status_code == 413
    assert http.put(ITEM_A, content=pack(idx)).status_code == 413


@pytest.mark.parametrize(
    "setting,limit", [("MAX_ITEMS", 1), ("MAX_BLOCKS", 1), ("MAX_PAYLOAD", 28)]
)
def test_quota_release_and_concurrent_insert(http, keys, monkeypatch, setting, limit):
    monkeypatch.setattr(server, setting, limit)
    item = pack(keys.index([]))
    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(
            pool.map(lambda url: http.put(url, content=item).status_code, [ITEM_A, ITEM_B])
        )
    assert sorted(codes) == [201, 507]
    (winner,) = http.get(CATALOG).json()["items"]
    assert http.delete(CATALOG + "/" + winner["id"]).status_code == 204
    assert http.put(ITEM_A, content=item).status_code == 201


def test_search_admission_and_event_loop(http, keys, monkeypatch):
    started, finish = Event(), Event()
    original = server.compare

    def delayed(index, query):
        started.set()
        assert finish.wait(timeout=10)
        return original(index, query)

    monkeypatch.setattr(server, "compare", delayed)
    assert http.put(ITEM_A, content=pack(keys.index(["word"]))).status_code == 201
    query = keys.query(["word"])
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(http.post, SEARCH, content=query)
        try:
            assert started.wait(timeout=5)
            assert http.get("/health").status_code == 200
            assert http.post(SEARCH, content=query).status_code == 429
        finally:
            finish.set()
        assert first.result().status_code == 200
    assert http.post(SEARCH, content=query).status_code == 200
