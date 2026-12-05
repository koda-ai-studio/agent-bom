"""A live ``agent-bom serve`` loses its Postgres, then gets it back.

The server reaches the shared Postgres through a TCP relay the test controls,
so cutting the relay is a real outage for every pooled and new connection.
Asserted against docs/RUNTIME_FAIL_MODES.md (storage unreachable, outage
breaker, what needs authentication state):

- liveness (``/health``, ``/livez``) keeps answering 200; ``/readyz`` answers 503;
- every credentialed request, valid, wrong or revoked, is refused with 503 and
  never served; a request with no credential is never served either;
- refusals use the error envelope with no exception text, driver name or
  database address;
- a valid key works again, and ``/readyz`` is 200, once the relay is back;
  a key revoked before the outage stays refused after it.
"""

from __future__ import annotations

import os
import secrets
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest

from tests._live_server import TcpRelay, raw_error_text, start_server, stop_server, wait_until

pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_BOM_POSTGRES_URL"),
    reason="requires a live PostgreSQL (AGENT_BOM_POSTGRES_URL)",
)


def _via(url: str, port: int) -> str:
    parts = urlsplit(url)
    netloc = parts.netloc.rsplit("@", 1)
    host = f"127.0.0.1:{port}"
    return urlunsplit(parts._replace(netloc=f"{netloc[0]}@{host}" if len(netloc) == 2 else host))


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[str, str, TcpRelay, Path]]:
    target = urlsplit(os.environ["AGENT_BOM_POSTGRES_URL"])
    relay = TcpRelay(target.hostname or "127.0.0.1", target.port or 5432)
    relay.restore()
    admin_key = secrets.token_urlsafe(32)
    env = {
        "AGENT_BOM_API_KEY": admin_key,
        "AGENT_BOM_POSTGRES_URL": _via(os.environ["AGENT_BOM_POSTGRES_URL"], relay.port),
        "AGENT_BOM_POSTGRES_CONNECT_TIMEOUT_SECONDS": "3",
    }
    if os.environ.get("AGENT_BOM_POSTGRES_MAINTENANCE_URL"):
        env["AGENT_BOM_POSTGRES_MAINTENANCE_URL"] = _via(os.environ["AGENT_BOM_POSTGRES_MAINTENANCE_URL"], relay.port)
    process, base, log = start_server(tmp_path, "outage", env)
    try:
        yield base, admin_key, relay, log
    finally:
        stop_server(process)
        relay.cut()


def _key(base: str, admin_key: str, role: str = "viewer") -> tuple[str, str]:
    created = httpx.post(
        f"{base}/v1/auth/keys",
        json={"name": f"outage-{secrets.token_hex(4)}", "role": role},
        headers={"X-API-Key": admin_key},
        timeout=30,
    )
    assert created.status_code == 201, created.text
    return created.json()["raw_key"], created.json()["key_id"]


def test_postgres_outage_fails_closed_and_recovers(server) -> None:
    base, admin_key, relay, log = server
    valid, _ = _key(base, admin_key)
    revoked, revoked_id = _key(base, admin_key)
    revocation = httpx.delete(f"{base}/v1/auth/keys/{revoked_id}", headers={"X-API-Key": admin_key}, timeout=30)
    assert revocation.status_code == 204
    assert httpx.get(f"{base}/v1/jobs", headers={"X-API-Key": valid}, timeout=30).status_code == 200
    assert httpx.get(f"{base}/v1/jobs", headers={"X-API-Key": revoked}, timeout=30).status_code == 401
    assert httpx.get(f"{base}/v1/jobs", timeout=30).status_code == 401
    assert httpx.get(f"{base}/readyz", timeout=30).status_code == 200

    relay.cut()
    db_address = f"127.0.0.1:{relay.port}"
    callers = {
        "valid managed key": {"X-API-Key": valid},
        "operator key": {"X-API-Key": admin_key},
        "revoked key": {"X-API-Key": revoked},
        "wrong key": {"X-API-Key": "abom_" + secrets.token_urlsafe(24)},
        "no credential": {},
    }
    for _ in range(2):  # the second round runs with the outage breaker open
        for who, headers in callers.items():
            started = time.monotonic()
            response = httpx.get(f"{base}/v1/jobs", headers=headers, timeout=60)
            elapsed = time.monotonic() - started
            assert response.status_code != 200, (who, response.text[:300])
            expected = {401, 503} if who == "no credential" else {503}
            assert response.status_code in expected, (who, response.status_code, response.text[:300])
            assert elapsed < 15, (who, elapsed)
            assert not raw_error_text(response.text, db_address), (who, response.text[:300])
            if response.status_code == 503:
                assert response.headers.get("Retry-After"), (who, dict(response.headers))
    for path in ("/health", "/livez"):
        assert httpx.get(f"{base}{path}", timeout=30).status_code == 200, path
    ready = httpx.get(f"{base}/readyz", timeout=30)
    assert ready.status_code == 503, ready.text
    assert not raw_error_text(ready.text, db_address), ready.text

    relay.restore()
    assert wait_until(lambda: httpx.get(f"{base}/v1/jobs", headers={"X-API-Key": valid}, timeout=30).status_code == 200, 60), log.read_text(
        errors="replace"
    )[-3000:]
    assert wait_until(lambda: httpx.get(f"{base}/readyz", timeout=30).status_code == 200, 30)
    assert httpx.get(f"{base}/v1/jobs", headers={"X-API-Key": revoked}, timeout=30).status_code == 401
    assert httpx.get(f"{base}/v1/jobs", timeout=30).status_code == 401
    server_log = log.read_text(errors="replace")
    assert valid not in server_log and admin_key not in server_log
