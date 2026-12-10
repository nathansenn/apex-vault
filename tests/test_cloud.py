"""Test the cloud-only entry point with disposable synthetic volumes."""

import hashlib
import json
import os
import secrets
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from fastapi.testclient import TestClient

from vault import cloud
from vault.keys import Keys

HERE = Path(__file__).resolve().parents[1]


@pytest.fixture
def volume(tmp_path):
    # Never call setuid in the pytest process. Test root behavior separately with a mock.
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("Temporary-volume tests require an unprivileged POSIX account.")
    token = secrets.token_hex(32)
    return tmp_path, token, hashlib.sha256(token.encode("ascii")).hexdigest()


def test_config_requires_digest_volume_and_valid_port():
    digest = secrets.token_hex(32)
    env = {"VAULT_TOKEN_SHA256": digest, "RAILWAY_VOLUME_MOUNT_PATH": "/data"}
    assert cloud.configuration(env) == (digest, 8080)
    assert cloud.configuration(env | {"PORT": "12345"}) == (digest, 12345)
    for overrides in (
        {"VAULT_TOKEN_SHA256": ""},
        {"VAULT_TOKEN_SHA256": "A" * 64},
        {"VAULT_TOKEN_SHA256": "injected secret"},
        {"RAILWAY_VOLUME_MOUNT_PATH": ""},
        {"RAILWAY_VOLUME_MOUNT_PATH": "/tmp"},
        {"PORT": "0"},
        {"PORT": "65536"},
        {"PORT": "1234oops"},
    ):
        with pytest.raises(cloud.BootError) as err:
            cloud.configuration(env | overrides)
        assert "injected secret" not in str(err.value) and digest not in str(err.value)


def test_mountinfo_requires_actual_writable_mount():
    good = "72 15 8:2 / /data rw,nosuid - ext4 /dev/sdb rw"
    cloud.verify_mount(good)
    for wrong in (
        "",
        good.replace("/data", "/data/vault"),
        good.replace("rw,nosuid", "ro,nosuid"),
        good.replace("ext4", "tmpfs"),
        good.replace("ext4", "overlay"),
    ):
        with pytest.raises(cloud.BootError):
            cloud.verify_mount(wrong)


def test_boot_restart_uses_same_data_and_credential(volume):
    root, token, digest = volume
    (root / "lost+found").mkdir()
    app = cloud.volume_app(root, digest)
    directory = root / "vault"
    assert directory.stat().st_mode & 0o777 == 0o700
    assert (directory / "token.sha256").read_text() == digest
    assert (directory / "vault.sqlite3").stat().st_mode & 0o777 == 0o600
    headers = {"Authorization": "Bearer " + token}
    path = "/v1/items/" + "a" * 32
    keys = Keys.generate(token)
    index = keys.index(["secret"])
    payload = keys.seal_bytes("a" * 32, b"content", b"secret")
    meta = keys.seal_bytes("a" * 32, b"metadata", b"meta")
    packet = struct.pack(">II", len(meta), len(index)) + meta + index + payload
    with TestClient(app) as http:
        assert http.get("/health").json() == {"ok": True}
        assert http.get("/v1/items").status_code == 401
        assert (
            http.get("/v1/items", headers={"Authorization": "Bearer " + digest}).status_code == 401
        )
        assert http.get("/docs", headers=headers).status_code == 404
        assert http.get("/local/items", headers=headers).status_code == 404
        assert http.put(path, content=packet, headers=headers).status_code == 201
    with TestClient(cloud.volume_app(root, digest), headers=headers) as http:
        assert http.get(path).content == payload
        result = http.post("/v1/search", content=keys.query(["secret"]))
        assert keys.contains(result.content[20:])
    with pytest.raises(cloud.BootError, match="digest does not match"):
        cloud.volume_app(root, secrets.token_hex(32))
    assert (directory / "token.sha256").read_text() == digest


@pytest.mark.parametrize(
    "missing", ["vault", "vault/vault.sqlite3", "vault/token.sha256", cloud.MARKER]
)
def test_missing_state_is_never_recreated(volume, missing):
    root, _, digest = volume
    cloud.volume_app(root, digest)
    path = root / missing
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()
    with pytest.raises(cloud.BootError):
        cloud.volume_app(root, digest)
    assert not path.exists()


def test_refuses_initialization_in_unknown_directory_or_symlink(volume):
    root, _, digest = volume
    (root / "unrelated").mkdir()
    with pytest.raises(cloud.BootError):
        cloud.volume_app(root, digest)
    assert not (root / "vault").exists()
    (root / "vault").symlink_to(root / "unrelated")
    (root / cloud.MARKER).touch()
    with pytest.raises(cloud.BootError):
        cloud.volume_app(root, digest)
    assert not list((root / "unrelated").iterdir())


def test_drop_root_before_database_open(tmp_path, monkeypatch):
    fake = Mock()
    fake.geteuid.side_effect = [0, cloud.SERVICE_ID, cloud.SERVICE_ID]
    monkeypatch.setattr(cloud, "os", fake)
    monkeypatch.setattr(cloud, "_sync", lambda root: None)
    # Allow Path methods to see real metadata, then simulate ownership after chown.
    original = Path.stat

    def metadata(self, *args, **kwargs):
        if self == tmp_path / "vault" and fake.setuid.called:
            return SimpleNamespace(st_uid=cloud.SERVICE_ID, st_mode=0o700)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", metadata)
    assert cloud._secure_directory(tmp_path) == (tmp_path / "vault", True)
    fake.assert_has_calls([call.setgroups([]), call.setgid(10001), call.setuid(10001)])


def test_container_includes_only_service_modules():
    dockerfile = (HERE / "Dockerfile").read_text()
    copies = [line for line in dockerfile.splitlines() if line.startswith("COPY")]
    assert copies == [
        "COPY constraints.txt requirements-cloud.txt ./",
        "COPY vault/__init__.py vault/cloud.py vault/server.py vault/he.py ./vault/",
    ]
    assert "--only-binary=:all:" in dockerfile
    assert 'CMD ["python", "-m", "vault.cloud"]' in dockerfile
    config = json.loads((HERE / "railway.json").read_text())
    assert config["deploy"]["healthcheckPath"] == "/health"
    assert config["deploy"]["numReplicas"] == 1
