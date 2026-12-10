"""Run with python -m tests.bench. Uses only a temporary synthetic vault."""

import multiprocessing
import secrets
import socket
import tempfile
import time
from pathlib import Path
from statistics import median

from vault.cli import provision, storage
from vault.client import FRAME, initialize
from vault.he import INPUT_SIZE, OUTPUT_SIZE


def measure(home: Path, address: str):
    vault = initialize(home / "client", address, secrets.token_hex(24))
    for n in range(1, 101):
        content = f"Trial {n}. Shared status. Series {n % 10}.".encode()
        vault.put(f"Record {n}", content, "chat" if n % 2 else "file")
        if n in (10, 100):
            for q in ("shared", "shared 0", "absent"):
                timings = []
                for _ in range(5):
                    start = time.perf_counter()
                    hits = vault.search(q)
                    timings.append(1000 * (time.perf_counter() - start))
                    assert len(hits) == {"shared": n, "shared 0": n // 10, "absent": 0}[q]
                terms = len(q.split())
                print(
                    f"{n:3d} records | {terms} term(s) | {len(hits):3d} hits | "
                    f"median {median(timings):.1f} ms | "
                    f"{n * (FRAME.size + terms * OUTPUT_SIZE)} response bytes | "
                    f"{terms * INPUT_SIZE} query bytes"
                )


def main():
    with tempfile.TemporaryDirectory() as parent:
        home = Path(parent) / "sample"
        provision(home)
        ctx = multiprocessing.get_context("spawn")
        ready = ctx.Event()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.listen(16)
            proc = ctx.Process(target=storage, args=(home / "server", sock, ready))
            proc.start()
        try:
            assert ready.wait(10)
            measure(home, f"http://127.0.0.1:{port}")
        finally:
            proc.terminate()
            proc.join(10)
            if proc.is_alive():
                proc.kill()
                proc.join()


if __name__ == "__main__":
    main()
