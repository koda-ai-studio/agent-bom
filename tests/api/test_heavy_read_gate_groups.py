"""Graph page reads and the estate aggregates queue in separate gates.

A canvas read of a large estate holds its slot for seconds; a findings page
behind it in one shared gate waited a second for a 50 ms answer.
"""

from __future__ import annotations

import asyncio

import pytest

from agent_bom.api import heavy_read_gate


def _scope(path: str) -> dict:
    return {"type": "http", "method": "GET", "path": path}


async def _noop_receive() -> dict:
    return {"type": "http.request"}


@pytest.mark.asyncio
async def test_findings_is_admitted_while_graph_reads_fill_their_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(heavy_read_gate, "_limits", lambda: (2, 8))
    heavy_read_gate.reset()
    release = asyncio.Event()
    entered: list[str] = []

    async def app(scope, receive, send):  # noqa: ANN001, ANN202
        entered.append(scope["path"])
        if scope["path"] == "/v1/graph":
            await release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def send(_message):  # noqa: ANN001, ANN202
        return None

    try:
        graphs = [asyncio.create_task(heavy_read_gate.admit(app, _scope("/v1/graph"), _noop_receive, send)) for _ in range(3)]
        await asyncio.sleep(0.05)
        assert entered.count("/v1/graph") == 2, "the graph gate admits its limit"
        await asyncio.wait_for(heavy_read_gate.admit(app, _scope("/v1/findings"), _noop_receive, send), 1)
        assert "/v1/findings" in entered
        release.set()
        await asyncio.gather(*graphs)
        assert entered.count("/v1/graph") == 3
    finally:
        release.set()
        heavy_read_gate.reset()


@pytest.mark.asyncio
async def test_estate_aggregates_still_share_one_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(heavy_read_gate, "_limits", lambda: (1, 8))
    heavy_read_gate.reset()
    release = asyncio.Event()
    entered: list[str] = []

    async def app(scope, receive, send):  # noqa: ANN001, ANN202
        entered.append(scope["path"])
        await release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def send(_message):  # noqa: ANN001, ANN202
        return None

    try:
        first = asyncio.create_task(heavy_read_gate.admit(app, _scope("/v1/overview"), _noop_receive, send))
        second = asyncio.create_task(heavy_read_gate.admit(app, _scope("/v1/findings"), _noop_receive, send))
        await asyncio.sleep(0.05)
        assert entered == ["/v1/overview"]
        release.set()
        await asyncio.gather(first, second)
    finally:
        release.set()
        heavy_read_gate.reset()
