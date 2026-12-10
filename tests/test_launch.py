"""Smoke test the installed CLI and restart using two real loopback sockets."""

import os
import secrets
import socket
import subprocess
import sys
import time

import httpx
import pytest


def free_ports():
    with socket.socket() as a, socket.socket() as b:
        for s in (a, b):
            s.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


@pytest.mark.skipif(os.name != "posix", reason="Checks POSIX graceful signal shutdown")
def test_two_process_start_stop_and_restart(tmp_path):
    password = secrets.token_hex(16)
    home = tmp_path / "vault-test"
    for i in (0, 1):
        ui, storage = free_ports()
        origin = f"http://127.0.0.1:{ui}"
        server = f"http://127.0.0.1:{storage}"
        log = tmp_path / f"log{i}"
        with log.open("w") as f:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "vault",
                    "start",
                    "--home",
                    str(home),
                    "--port",
                    str(ui),
                    "--storage-port",
                    str(storage),
                ],
                stdout=f,
            )
        try:
            for _ in range(200):
                assert proc.poll() is None
                if "/#" in log.read_text():
                    break
                time.sleep(0.05)
            key = log.read_text().strip().split("/#")[-1]
            assert len(key) == 64
            with httpx.Client(base_url=origin, trust_env=False, timeout=10) as net:
                assert net.get(server + "/health").json() == {"ok": True}
                assert net.get("/local/state").status_code == 403
                net.headers.update({"X-Vault-Client": key})
                mode = "unlock" if i else "create"
                assert net.post("/local/" + mode, json={"passphrase": password}).json()["unlocked"]
                if i == 0:
                    assert net.post(
                        "/local/chat", json={"title": "example", "body": "kiwifruit"}
                    ).is_success
                assert (
                    len(net.post("/local/search", json={"query": "kiwifruit"}).json()["items"]) == 1
                )
        finally:
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for port in (ui, storage):
            with socket.socket() as s:
                assert s.connect_ex(("127.0.0.1", port)) != 0
