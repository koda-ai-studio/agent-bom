"""The API must drain graph work before killing the shared worker pool."""

from __future__ import annotations

import asyncio
import threading

import pytest


@pytest.mark.asyncio
@pytest.mark.parametrize("seconds", [0, 10])
async def test_shutdown_uses_remaining_budget_before_stopping_graph_children(monkeypatch, seconds):
    from agent_bom.api import current_graph_builds, push_ingest_process, server

    events = []
    loop_thread = threading.get_ident()

    def wait_graph(timeout):
        events.append(("graph", timeout, threading.get_ident()))
        return timeout > 0

    monkeypatch.setattr(server, "_shutting_down", False)
    monkeypatch.setenv("AGENT_BOM_SHUTDOWN_DRAIN_SECONDS", str(seconds))
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_PREWARM", "0")
    monkeypatch.setattr(current_graph_builds, "wait_for_current_builds", wait_graph)
    monkeypatch.setattr(push_ingest_process, "shutdown_pool", lambda: events.append(("pool",)))
    async with server._lifespan(server.app):
        events.clear()

    assert [event[0] for event in events] == ["graph", "pool"]
    _, remaining, worker = events[0]
    assert worker != loop_thread
    if seconds:
        assert 0 < remaining < seconds
    else:
        assert remaining == 0


@pytest.mark.asyncio
async def test_running_projection_finishes_before_child_pool_teardown(monkeypatch):
    from agent_bom.api import current_graph_builds, push_ingest_process, server

    queue = current_graph_builds.CurrentBuildQueue(workers=1)
    monkeypatch.setattr(current_graph_builds, "_QUEUE", queue)
    started = threading.Event()
    release = threading.Event()
    events = []

    class Store:
        def _current_id(self, tenant):
            started.set()
            assert release.wait(5)
            events.append(tenant)
            return "current-estate:one"

    def wait_graph(timeout):
        events.append("draining")
        release.set()
        return queue.wait_idle(timeout)

    monkeypatch.setattr(current_graph_builds, "wait_for_current_builds", wait_graph)

    monkeypatch.setattr(server, "shutdown_scan_executor", lambda **kwargs: events.append("scans"))
    monkeypatch.setattr(push_ingest_process, "shutdown_pool", lambda: events.append("pool"))
    try:
        assert queue.submit(Store(), "one") is not None
        assert await asyncio.to_thread(started.wait, 5)
        await server._drain_scan_workers(None, asyncio.get_running_loop().time() + 5)
        assert events == ["scans", "draining", "one", "pool"]
    finally:
        release.set()
        queue.executor.shutdown(wait=True)
