"""Streaming response bodies under the two-tenant estate.

The matrix sweep reads whole bodies, so server-sent event streams that never
complete are skipped there (``GET_SKIPS``). Here every stream is read with a
time and byte cap: each tenant's stream must carry its own activity and never
the other tenant's marker or the canary secret, and a stream for another
tenant's resource is refused. A guard fails when a new streaming route is
neither covered here nor already swept as a finite body by the matrix.
"""

from __future__ import annotations

import inspect
import logging
import re
import secrets
import time
from collections.abc import Iterator
from datetime import datetime, timezone

import pytest
from fastapi.routing import iter_route_contexts

from agent_bom.api.gateway_activity_store import SQLiteGatewayActivityStore, set_gateway_activity_store
from agent_bom.api.routes import gateway_feed
from agent_bom.api.server import app
from agent_bom.runtime.gateway_events import GatewayRuntimeEventType
from tests._tenant_estate import GET_SKIPS, TENANTS, Estate, build_estate

MAX_BYTES = 256 * 1024
MAX_SECONDS = 8.0

# Streaming handlers, found by what their source returns.
_STREAMING = re.compile(
    r"StreamingResponse|EventSourceResponse|text/event-stream|application/x-ndjson|_ndjson_attachment|redacted_body_chunks"
)

# Every streaming route and where its body is checked across tenants.
STREAMING_ROUTES = {
    "/v1/gateway/feed/stream": "bounded SSE read in this file",
    "/v1/scan/{job_id}/stream": "bounded SSE read in this file",
    "/v1/scan/{job_id}": "finite JSON body, swept by test_http_tenant_isolation_matrix",
    "/v1/audit/export": "finite NDJSON body, swept by test_http_tenant_isolation_matrix",
    "/v1/compliance/{framework}/report": "finite bundle body, swept by test_http_tenant_isolation_matrix",
}


@pytest.fixture
def estate(tmp_path, monkeypatch, caplog) -> Iterator[Estate]:
    caplog.set_level(logging.DEBUG)
    # The feed stream refuses the in-memory ledger; give it the durable SQLite one.
    set_gateway_activity_store(SQLiteGatewayActivityStore(str(tmp_path / "gateway-activity.db")))
    # Bound each connection so a stream ends on its own well inside MAX_SECONDS.
    monkeypatch.setattr(gateway_feed, "_STREAM_MAX_SECONDS", 2.0)
    estate = build_estate(tmp_path, monkeypatch)
    for tenant in TENANTS:
        # Canonical gateway event: the ledger keeps metadata only, so the
        # canary rides in a free-text field it must never stream back.
        alert = {
            "event_type": GatewayRuntimeEventType.ENFORCEMENT_BLOCKED.value,
            "event_id": f"evt-{secrets.token_hex(8)}",
            "event_timestamp": datetime.now(timezone.utc).isoformat(),
            "agent_id": f"agent-{estate.markers[tenant]}",
            "tool": f"tool-{estate.markers[tenant]}",
            "upstream": "probe-upstream",
            "message": f"{estate.markers[tenant]} saw {estate.canary}",
        }
        pushed = estate.client.post("/v1/proxy/audit", json={"source_id": "proxy", "alerts": [alert]}, headers=estate.headers(tenant))
        assert pushed.status_code == 200, pushed.text
        assert pushed.json().get("gateway_activity_durable") is not False, pushed.text
    yield estate
    set_gateway_activity_store(None)


def _read(estate: Estate, who: str | None, path: str) -> tuple[int, str]:
    """Status and at most MAX_BYTES of the body, giving up after MAX_SECONDS."""
    headers = estate.headers(who) if who else {}
    started = time.monotonic()
    chunks: list[bytes] = []
    size = 0
    with estate.client.stream("GET", path, headers=headers) as response:
        for chunk in response.iter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BYTES or time.monotonic() - started > MAX_SECONDS:
                break
        status = response.status_code
    assert time.monotonic() - started < MAX_SECONDS + 5, path
    return status, b"".join(chunks).decode(errors="replace")


def _other(tenant: str) -> str:
    return TENANTS[1 - TENANTS.index(tenant)]


def test_gateway_feed_stream_carries_only_the_callers_activity(estate: Estate, caplog) -> None:
    for who, tenant in (("tenant-a", "tenant-a"), ("tenant-b", "tenant-b"), ("viewer-a", "tenant-a")):
        status, body = _read(estate, who, "/v1/gateway/feed/stream")
        assert status == 200, (who, body[:300])
        assert estate.markers[tenant] in body, f"{who} stream lacks its own activity: {body[:300]}"
        assert estate.markers[_other(tenant)] not in body, f"{who} stream carries {_other(tenant)}'s activity"
        assert estate.canary not in body, f"{who} stream carries the canary secret"
    status, body = _read(estate, None, "/v1/gateway/feed/stream")
    assert status == 401 and estate.markers["tenant-a"] not in body


def test_gateway_feed_stream_refuses_another_tenants_cursor(estate: Estate) -> None:
    status, body = _read(estate, "tenant-a", "/v1/gateway/feed/stream")
    cursors = re.findall(r"^id: ?(\S+)", body, flags=re.MULTILINE)
    assert cursors, body[:300]
    status, body = _read(estate, "tenant-b", f"/v1/gateway/feed/stream?cursor={cursors[-1]}")
    assert status in {400, 403, 404}, (status, body[:300])
    assert estate.markers["tenant-a"] not in body


def test_scan_progress_stream_is_refused_for_another_tenants_job(estate: Estate) -> None:
    for tenant in TENANTS:
        own = f"/v1/scan/{estate.job_ids[tenant]}/stream"
        status, body = _read(estate, tenant, own)
        assert status == 200, (tenant, body[:300])
        assert "done" in body, f"{tenant} own job stream never reached its terminal event: {body[:300]}"
        assert estate.canary not in body
        other = f"/v1/scan/{estate.job_ids[_other(tenant)]}/stream"
        status, body = _read(estate, tenant, other)
        assert status in {403, 404}, (tenant, status, body[:300])
        assert estate.markers[_other(tenant)] not in body and estate.canary not in body
    status, _ = _read(estate, "viewer-a", f"/v1/scan/{estate.job_ids['tenant-b']}/stream")
    assert status in {403, 404}
    status, _ = _read(estate, None, f"/v1/scan/{estate.job_ids['tenant-a']}/stream")
    assert status == 401


def test_canary_from_streams_never_reaches_logs(estate: Estate, caplog) -> None:
    for who in TENANTS:
        _read(estate, who, "/v1/gateway/feed/stream")
        _read(estate, who, f"/v1/scan/{estate.job_ids[who]}/stream")
    assert not [r.getMessage() for r in caplog.records if estate.canary in r.getMessage()]


def test_every_streaming_route_is_covered() -> None:
    found: set[str] = set()
    for ctx in iter_route_contexts(app.routes):
        endpoint = getattr(ctx.route, "endpoint", None)
        path = ctx.path or ""
        if endpoint is None or not path.startswith("/v1/"):
            continue
        response_class = getattr(ctx.route, "response_class", None)
        streaming_class = isinstance(response_class, type) and "Stream" in "".join(c.__name__ for c in response_class.__mro__)
        try:
            source = inspect.getsource(endpoint)
        except (OSError, TypeError):
            source = ""
        if streaming_class or _STREAMING.search(source):
            found.add(path)
    assert found == set(STREAMING_ROUTES), (
        f"uncovered streaming routes: {sorted(found - set(STREAMING_ROUTES))}; stale entries: {sorted(set(STREAMING_ROUTES) - found)}"
    )
    assert {path for path, where in STREAMING_ROUTES.items() if "this file" in where} == set(GET_SKIPS)
