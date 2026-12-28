"""Addressed graph reads may recover without replaying dependencies or writes."""

import pytest
from fastapi import APIRouter, FastAPI, Request
from fastapi.testclient import TestClient

from agent_bom.api.routes.graph_routes import _admission, _recovery, _runtime

Disconnected = type("OperationalError", (Exception,), {"__module__": "psycopg"})
CheckoutTimeout = type("PoolTimeout", (Exception,), {"__module__": "psycopg_pool"})


@pytest.fixture(autouse=True)
def driver_errors(monkeypatch):
    monkeypatch.setattr(_recovery, "postgres_operational_errors", lambda: (Disconnected, CheckoutTimeout))


@pytest.mark.parametrize("failure", [Disconnected, CheckoutTimeout])
def test_addressed_page_recovers_once_across_snapshot_and_page(monkeypatch, failure):
    calls = []
    router = APIRouter(route_class=_admission._GraphAdmissionRoute)

    def read(step):
        calls.append(step)
        if calls.count(step) == 1:
            raise failure()
        return step

    async def require(request):
        await _runtime._graph_store_call(read, "check")

    monkeypatch.setattr(_admission, "_require_addressed_snapshot", require)

    @router.get("/graph")
    async def page(request: Request):
        calls.append("handler")
        return await _runtime._graph_store_call(read, "page")

    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        assert client.get("/graph?scan=abc").json() == "page"
    assert calls == ["check", "check", "handler", "page", "page"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("enabled", "scan", "state"), [(False, "abc", None), (True, "", None), (True, "abc", "57014"), (True, "abc", "28000")]
)
async def test_unaddressed_or_non_transport_errors_do_not_retry(enabled, scan, state):
    calls = []

    def read():
        calls.append(1)
        error = Disconnected()
        error.sqlstate = state
        raise error

    with _recovery.page_recovery(enabled, scan), pytest.raises(Disconnected):
        await _recovery.read_store(read)
    assert calls == [1]


@pytest.mark.asyncio
async def test_budget_exhaustion_propagates_and_resets():
    calls = []

    def read():
        calls.append(1)
        raise CheckoutTimeout()

    with _recovery.page_recovery(True, "abc"):
        with pytest.raises(CheckoutTimeout):
            await _recovery.read_store(read)
        with pytest.raises(CheckoutTimeout):
            await _recovery.read_store(read)
    assert len(calls) == 4
    with pytest.raises(CheckoutTimeout):
        await _recovery.read_store(read)
    assert len(calls) == 5


@pytest.mark.asyncio
async def test_extended_window_can_outlast_three_pool_timeouts(monkeypatch):
    from agent_bom import config

    monkeypatch.setattr(config, "FAILOVER_GRACE_SECONDS", 60, raising=False)
    delays = []

    async def pause(delay):
        delays.append(delay)

    def read():
        if len(delays) < 3:
            raise CheckoutTimeout()
        return "pinned"

    monkeypatch.setattr(_recovery.asyncio, "sleep", pause)
    with _recovery.page_recovery(True, "abc"):
        assert await _recovery.read_store(read) == "pinned"
    assert delays == [0.5, 1.0, 2.0]
