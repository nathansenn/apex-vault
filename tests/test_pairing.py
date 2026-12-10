"""Cloud onboarding must not disclose a secret or upload a chat during preview."""

import hashlib
import io
import json
import secrets
import zipfile
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from scripts.connection import generate
from tests.test_flow import ORIGIN, PASSWORD, REMOTE, storage
from vault import cli, client, local
from vault.keys import IntegrityError, Keys
from vault.pairing import cloud_origin


@contextmanager
def portal(home, events, dirname="cloud"):
    with storage(home / "server", events) as transport:
        secret = secrets.token_hex(32)
        app = local.create_app(home / dirname, None, secret, 8765, transport)
        with TestClient(app, base_url=ORIGIN, headers={"X-Vault-Client": secret}) as ui:
            yield ui


def connect_data(home):
    return {"token": (home / "client/setup.token").read_text(), "server": REMOTE}


def test_pair_import_restore(tmp_path):
    home = tmp_path / "av"
    cli.provision(home)
    creds = connect_data(home)
    events = []
    pw = {"passphrase": PASSWORD}
    with portal(home, events) as ui:
        assert ui.get("/local/state").json()["needs_setup"]
        assert ui.post("/local/create", json=pw).status_code == 409
        assert ui.post("/local/connect", json=dict(creds, token="bad")).status_code == 400
        assert ui.post("/local/connect", json=dict(creds, token="0" * 64)).status_code == 502
        assert ui.get("/local/state").json()["needs_setup"]
        r = ui.post("/local/connect", json=creds)
        assert not r.json()["needs_setup"] and not r.json()["initialized"]
        assert not list((home / "cloud").iterdir())
        assert creds["token"] not in r.text
        assert ui.post("/local/create", json=pw).json()["unlocked"]
        assert ui.post("/local/connect", json=creds).status_code == 409
        blob = ui.get("/local/backup").content
        assert creds["token"].encode() not in blob
        assert PASSWORD.encode() not in blob
        assert Keys.read_origin(blob) == REMOTE
        assert tuple((home / "cloud").iterdir()) == (home / "cloud" / client.KEYFILE,)
        export = io.BytesIO()
        with zipfile.ZipFile(export, mode="w") as z:
            z.writestr(
                "conversations.json",
                json.dumps(
                    [
                        {
                            "title": "private test widget",
                            "messages": [{"role": "user", "content": "zebramotor"}],
                        },
                        {
                            "title": "unselected chat",
                            "messages": [{"role": "user", "content": "privatecarrot"}],
                        },
                    ]
                ),
            )
        payload = {"file": ("conversations.zip", export.getvalue())}
        preview = ui.post("/local/import/preview", files=payload).json()
        assert preview["total"] == 2 and all(row[0] == "GET" for row in events)
        result = ui.post(
            "/local/import/commit",
            files=payload,
            data={"digest": preview["digest"], "selected": "[0]"},
        ).json()
        assert result["saved"] == 1
        assert len([e for e in events if e[0] == "PUT"]) == 1
        assert not ui.post("/local/search", json={"query": "privatecarrot"}).json()["items"]
        assert ui.post("/local/lock").status_code == 200
    with portal(home, events) as ui:
        assert ui.get("/local/state").json()["server"] == REMOTE
        assert ui.post("/local/unlock", json=pw).json()["unlocked"]
        assert len(ui.post("/local/search", json={"query": "zebramotor"}).json()["items"]) == 1
    with portal(home, events, "second") as ui:
        assert ui.post("/local/connect", json=creds).status_code == 400
    for _method, path, req, resp in events:
        for value in (
            PASSWORD,
            "private test widget",
            "zebramotor",
            "privatecarrot",
            "conversations.zip",
        ):
            assert value.encode() not in path.encode() + req + resp


def test_authenticate_origin_before_first_request(tmp_path):
    home = tmp_path / "home"
    cli.provision(home)
    events = []
    with portal(home, events) as ui:
        ui.post("/local/connect", json=connect_data(home)).raise_for_status()
        ui.post("/local/create", json={"passphrase": PASSWORD}).raise_for_status()
    keyfile = home / "cloud" / client.KEYFILE
    raw = keyfile.read_bytes()
    with pytest.raises(IntegrityError):
        client.Vault(Keys.unwrap(raw, PASSWORD), "https://evil.example")
    keyfile.write_bytes(raw.replace(b"store.example", b"other.example"))
    events.clear()
    with portal(home, events) as ui:
        assert ui.post("/local/unlock", json={"passphrase": PASSWORD}).status_code == 401
        assert not events


@pytest.mark.parametrize(
    "bad",
    [
        "http://remote.example",
        "http://127.0.0.1",
        "https://host.example/a",
        "https://host/?q=p",
        "https://host:0",
        "https://host@other.example",
        "https://host#secret",
        "https://host\n",
    ],
)
def test_require_https_origin(bad):
    with pytest.raises(ValueError):
        cloud_origin(bad)


def test_generate_connection_no_overwrite(tmp_path):
    path = tmp_path / "test.connection"
    digest = generate(REMOTE, path)
    data = json.loads(path.read_bytes())
    assert data["server"] == REMOTE and len(data["token"]) == 64
    assert hashlib.sha256(data["token"].encode()).hexdigest() == digest
    with pytest.raises(FileExistsError):
        generate(REMOTE, path)
