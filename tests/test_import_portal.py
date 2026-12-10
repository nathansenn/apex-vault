import hashlib
import io
import json
import stat
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from tests.test_flow import PASSWORD, browser
from vault import cli, client, import_portal, importer

PREVIEW = "/local/import/preview"
COMMIT = "/local/import/commit"
PHRASE = {"passphrase": PASSWORD}


def thread(title, body):
    return {"title": title, "messages": [{"role": "user", "content": body}]}


def bundle(files):
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    return target.getvalue()


def confirm(ui, file, digest, selection):
    return ui.post(
        COMMIT,
        files={"file": file},
        data={"digest": digest, "selected": json.dumps(selection)},
    )


@pytest.fixture
def account(tmp_path):
    home = tmp_path / "home"
    cli.provision(home)
    return home


@pytest.fixture
def opened(account):
    traffic = []
    with browser(account, traffic) as ui:
        assert ui.post("/local/create", json=PHRASE).status_code == 200
        traffic.clear()
        yield ui, traffic


def test_preview_select_import_search_and_no_spill(opened, account, monkeypatch):
    ui, traffic = opened
    selected = thread("Space budget", "heliotrope proposition")
    skipped = thread("Trip log", "marmalade " + "a" * (1024 * 1024))
    raw = json.dumps([skipped, {"messages": []}, selected]).encode()
    file = ("conversations.json", raw)
    digest = hashlib.sha256(raw).hexdigest()

    def forbid_rollover(*args, **kwargs):
        pytest.fail("plaintext reached temporary disk storage")

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", forbid_rollover)
    assert confirm(ui, file, digest, [1]).status_code == 409
    preview = ui.post(PREVIEW, files={"file": file})
    assert preview.status_code == 200
    assert preview.headers["Cache-Control"] == "no-store"
    assert b"heliotrope" not in preview.content
    assert preview.json() == {
        "total": 2,
        "blocks": 2,
        "available": 512,
        "partial": 1,
        "digest": digest,
        "items": [
            {
                "index": 0,
                "title": "Trip log",
                "size": 16 + 1024 * 1024,
                "blocks": 1,
                "scope": "partial",
            },
            {"index": 1, "title": "Space budget", "size": 28, "blocks": 1, "scope": "text"},
        ],
    }
    assert [row[:2] for row in traffic] == [("GET", "/v1/items")]
    committed = confirm(ui, file, digest, [1]).json()
    assert committed["saved"] == 1 and "error" not in committed
    (item,) = committed["items"]
    assert item["kind"] == "chat" and item["title"] == "Space budget"
    assert confirm(ui, file, digest, [1]).status_code == 409
    assert ui.get("/local/items").json()["items"] == [item]
    assert ui.get("/local/items/" + item["id"]).content == b"User: heliotrope proposition"
    assert ui.post("/local/search", json={"query": "heliotrope"}).json()["items"] == [item]
    for secret in [b"Trip log", b"Space budget", b"heliotrope", b"marmalade", digest.encode()]:
        for _, path, req, res in traffic:
            assert secret not in path.encode() + req + res
        for folder in ("server", "client"):
            for stored in (account / folder).iterdir():
                assert secret not in stored.read_bytes()


def test_auth_before_parsing_and_session_bound_preview(account):
    file = ("Log.md", b"archive")
    with browser(account, []) as ui:
        for endpoint in (PREVIEW, COMMIT):
            assert ui.post(endpoint, headers={"X-Vault-Client": "wrong"}).status_code == 403
            assert ui.post(endpoint, headers={"Origin": "https://example.org"}).status_code == 403
            assert ui.post(endpoint).status_code == 423
        assert ui.post("/local/create", json=PHRASE).status_code == 200
        digest = ui.post(PREVIEW, files={"file": file}).json()["digest"]
        assert ui.post("/local/lock").status_code == 200
        assert confirm(ui, file, digest, [0]).status_code == 423
        assert ui.post("/local/unlock", json=PHRASE).status_code == 200
        assert confirm(ui, file, digest, [0]).status_code == 409


def test_revalidate_digest_selection_and_quota(opened, monkeypatch):
    ui, traffic = opened
    file = ("Notes.txt", b" " + " ".join(map(str, range(530))).encode())
    preview = ui.post(PREVIEW, files={"file": file}).json()
    assert preview["blocks"] == 2
    digest = preview["digest"]
    for selected in [[], [0, 0], [False], [0.0], [-1], [1], ["0"], {}, None]:
        assert confirm(ui, file, digest, selected).status_code == 400
    assert confirm(ui, file, "0" * 64, [0]).status_code == 409
    assert confirm(ui, ("Changed.md", file[1]), digest, [0]).status_code == 409
    assert confirm(ui, ("Notes.txt", b"tampered"), digest, [0]).status_code == 409
    for key, limit in [("MAX_BLOCKS", 1), ("MAX_PAYLOAD", len(file[1]) + 27), ("MAX_ITEMS", 0)]:
        with monkeypatch.context() as patch:
            patch.setattr(import_portal, key, limit)
            assert confirm(ui, file, digest, [0]).status_code == 409
    assert all(row[0] == "GET" for row in traffic)
    assert confirm(ui, file, digest, [0]).json()["saved"] == 1
    assert ui.post(PREVIEW, files={"file": file}).json()["available"] == 510


def test_partial_failure_stops_without_replay(opened, monkeypatch):
    ui, _ = opened
    raw = json.dumps([thread("A", "one"), thread("B", "two"), thread("C", "three")]).encode()
    file = ("conversations.json", raw)
    digest = ui.post(PREVIEW, files={"file": file}).json()["digest"]
    original = client.Vault.put
    calls = []

    def stop_second(vault, title, body, kind):
        calls.append(title)
        if len(calls) == 2:
            raise client.RemoteError("example-sensitive-error")
        return original(vault, title, body, kind)

    monkeypatch.setattr(client.Vault, "put", stop_second)
    result = confirm(ui, file, digest, [1, 0, 2]).json()
    assert result["saved"] == 1 and "example-sensitive-error" not in result["error"]
    assert result["items"] == ui.get("/local/items").json()["items"]
    assert calls == ["B", "A"]
    assert confirm(ui, file, digest, [1, 0, 2]).status_code == 409


def test_lock_during_batch_cancels_later_writes(opened, monkeypatch):
    ui, _ = opened
    file = ("conversations.json", json.dumps([thread("A", "one"), thread("B", "two")]).encode())
    digest = ui.post(PREVIEW, files={"file": file}).json()["digest"]
    original = client.Vault.put
    seen = []
    entered, release = Event(), Event()

    def pause_after_write(vault, title, body, kind):
        seen.append(title)
        result = original(vault, title, body, kind)
        entered.set()
        assert release.wait(5)
        return result

    monkeypatch.setattr(client.Vault, "put", pause_after_write)
    with ThreadPoolExecutor() as pool:
        response = pool.submit(confirm, ui, file, digest, [0, 1])
        try:
            assert entered.wait(5)
            assert ui.post(PREVIEW, files={"file": file}).status_code == 409
            assert ui.post("/local/lock").status_code == 200
        finally:
            release.set()
        assert response.result(timeout=5).status_code == 423
    assert seen == ["A"]


def test_zip_shards_text_and_malformed_multipart(opened, tmp_path):
    ui, _ = opened
    data = bundle(
        {
            "nested/conversations-010.json": json.dumps([thread("Late", "last")]),
            "nested/conversations-002.json": json.dumps([thread("Early", "first")]),
            "unrelated/attachment": b"attachment\xff",
        }
    )
    path = tmp_path / "sample.zip"
    path.write_bytes(data)
    assert list(importer.iter_chats(path)) == [("Early", b"User: first"), ("Late", b"User: last")]
    file = ("chats.zip", data)
    preview = ui.post(PREVIEW, files={"file": file}).json()
    assert [row["title"] for row in preview["items"]] == ["Early", "Late"]
    assert confirm(ui, file, preview["digest"], [1]).json()["items"][0]["title"] == "Late"
    single = bundle({"conversations.json": json.dumps(thread("Coffee", "café"))})
    assert importer.parse_chats("ChatGPT.ZIP", single) == [("Coffee", "User: café".encode())]
    assert importer.parse_chats("Simple.md", b"\xef\xbb\xbf# test\r\n") == [
        ("Simple", b"# test\r\n")
    ]
    assert importer.parse_chats("empty.txt", b"\n") == []
    assert ui.post(PREVIEW, files=[("file", file), ("file", file)]).status_code == 400
    assert ui.post(COMMIT, files={"file": file}).status_code == 400
    assert ui.post(PREVIEW, json={"file": "not a file"}).status_code == 415
    assert ui.post(PREVIEW, files={"file": ("bad.zip", b"private")}).status_code == 400


@pytest.mark.parametrize(
    "name",
    [
        "../conversations.json",
        "folder/../evil",
        "/conversations.json",
        "C:/file",
        r"dir\conversations.json",
        "nested/conversations.json",
        "conversations-01.json",
    ],
)
def test_reject_traversal_or_ambiguous_zip(name):
    data = bundle({"conversations.json": b"[]", name: b"private"})
    with pytest.raises(ValueError) as error:
        importer.parse_chats("file.zip", data)
    assert "private" not in str(error.value)


def test_zip_limits_symlink_corruption_and_bad_text(monkeypatch):
    link = zipfile.ZipInfo("conversations.json")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    for name, data in [
        ("bad.zip", bundle({link: b"[]"})),
        ("bad.zip", bundle({"unrelated": b"[]"})),
        ("bad.zip", bundle({"conversations.json": b"[]"})[:-10]),
        ("bad.md", b"\x00"),
        ("bad.txt", b"\xff"),
        ("bad.html", b"hello"),
    ]:
        with pytest.raises(ValueError):
            importer.parse_chats(name, data)
    data = bundle({"conversations-000.json": b" " * 2048, "conversations-001.json": b" " * 2048})
    monkeypatch.setattr(importer, "MAX_EXPORT_BYTES", 3000)
    with pytest.raises(ValueError, match="Combined"):
        importer.parse_chats("large.zip", data)
    monkeypatch.setattr(importer, "MAX_ZIP_MEMBERS", 1)
    with pytest.raises(ValueError, match="too many"):
        importer.parse_chats("many.zip", data)
