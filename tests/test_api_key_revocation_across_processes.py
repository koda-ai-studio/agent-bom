"""A key revoked through one API process is refused by another on its next request.

Two ``agent-bom serve`` processes share one Postgres key store, as replicas do.
Both verify the key first, so each holds it in its per-process verify cache;
revocation through the first must still refuse the key on the second with no
wait (docs/RUNTIME_FAIL_MODES.md, API key verify cache).
"""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_BOM_POSTGRES_URL"),
    reason="requires a live PostgreSQL (AGENT_BOM_POSTGRES_URL) shared by both processes",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start(tmp_path: Path, name: str, admin_key: str) -> tuple[subprocess.Popen[bytes], str]:
    port = _free_port()
    state = tmp_path / name
    state.mkdir()
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(sys.path),
        "AGENT_BOM_STATE_DIR": str(state),
        "HOME": str(state),
        "AGENT_BOM_API_KEY": admin_key,
        "AGENT_BOM_API_KEY_VERIFY_CACHE_TTL_SECONDS": "60",
    }
    log = (tmp_path / f"{name}.log").open("wb")
    process = subprocess.Popen(  # noqa: S603 - fixed argv
        [sys.executable, "-m", "agent_bom", "serve", "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    return process, f"http://127.0.0.1:{port}"


def _wait_ready(process: subprocess.Popen[bytes], base: str, log: Path) -> None:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        assert process.poll() is None, log.read_text(errors="replace")[-4000:]
        try:
            if httpx.get(f"{base}/health", timeout=5).status_code == 200:
                return
        except httpx.HTTPError:
            # During startup, health checks may fail until the server is listening.
            # Ignore transient HTTP/connection errors and retry until the deadline.
            continue
        time.sleep(0.5)
    raise AssertionError(f"{base} did not become healthy:\n{log.read_text(errors='replace')[-4000:]}")


@pytest.fixture
def replicas(tmp_path: Path) -> Iterator[tuple[str, str, str]]:
    admin_key = secrets.token_urlsafe(32)
    started = [_start(tmp_path, name, admin_key) for name in ("replica-a", "replica-b")]
    try:
        for (process, base), name in zip(started, ("replica-a", "replica-b"), strict=True):
            _wait_ready(process, base, tmp_path / f"{name}.log")
        yield started[0][1], started[1][1], admin_key
    finally:
        for process, _ in started:
            process.terminate()
        for process, _ in started:
            try:
                process.wait(30)
            except subprocess.TimeoutExpired:
                process.kill()


def test_revocation_through_one_process_is_refused_by_the_other_at_once(replicas) -> None:
    replica_a, replica_b, admin_key = replicas
    admin = {"X-API-Key": admin_key}
    created = httpx.post(
        f"{replica_a}/v1/auth/keys",
        json={"name": f"revocation-{secrets.token_hex(4)}", "role": "viewer"},
        headers=admin,
        timeout=30,
    )
    assert created.status_code == 201, created.text
    key = {"X-API-Key": created.json()["raw_key"]}

    for base in (replica_a, replica_b):
        for _ in range(2):  # the second read is served through the warm verify cache
            assert httpx.get(f"{base}/v1/jobs", headers=key, timeout=30).status_code == 200, base

    revoked = httpx.delete(f"{replica_a}/v1/auth/keys/{created.json()['key_id']}", headers=admin, timeout=30)
    assert revoked.status_code == 204, revoked.text

    assert httpx.get(f"{replica_b}/v1/jobs", headers=key, timeout=30).status_code == 401
    assert httpx.get(f"{replica_a}/v1/jobs", headers=key, timeout=30).status_code == 401
    assert httpx.get(f"{replica_b}/v1/jobs", headers=admin, timeout=30).status_code == 200
