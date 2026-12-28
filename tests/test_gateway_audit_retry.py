"""A remote outage must not serialize local post-decision durability."""

import asyncio

import pytest

from agent_bom.runtime.gateway_audit import build_control_plane_audit_sink
from agent_bom.runtime.gateway_contracts import GatewayAuditDeliveryUnavailableError


def _event(number):
    return {"tenant_id": "default", "action": "gateway.fleet_blocked", "event_id": f"decision-{number}"}


@pytest.mark.asyncio
async def test_inflight_send_does_not_stop_durable_ingress(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    sending = asyncio.Event()
    release = asyncio.Event()
    drained = asyncio.Event()
    ids = []

    async def sender(payload, headers):
        sending.set()
        await release.wait()
        ids.extend(event["event_id"] for event in payload["alerts"])
        if len(ids) == 2:
            drained.set()
        return {"accepted_alert_count": 1, "durable_accepted_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=sender)
    await sink.start()
    first = asyncio.create_task(sink(_event(1)))
    try:
        await asyncio.wait_for(sending.wait(), 2)
        await asyncio.wait_for(sink(_event(2)), 1)
        assert sink.health()["backlog_bytes"] > 0
        release.set()
        await asyncio.wait_for(drained.wait(), 2)
        assert ids == ["decision-1", "decision-2"]
        assert sink.health()["backlog_bytes"] == 0
    finally:
        release.set()
        await first
        await sink.aclose()


@pytest.mark.asyncio
async def test_outage_does_not_retry_per_event_or_approve_without_receipt(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    batches = []

    async def unavailable(payload, headers):
        batches.append([event["event_id"] for event in payload["alerts"]])
        raise ConnectionError

    sink = build_control_plane_audit_sink("https://control.example", None, sender=unavailable)
    await sink.start()
    try:
        await sink(_event(1))
        await sink(_event(2))
        assert batches == [["decision-1"]]
        with pytest.raises(GatewayAuditDeliveryUnavailableError):
            await sink.admit_before_tool_execution(_event(3))
        assert sink.health()["backlog_bytes"] > 0
    finally:
        await sink.aclose()

    async def recovered(payload, headers):
        batches.append([event["event_id"] for event in payload["alerts"]])
        return {"accepted_alert_count": 3, "durable_accepted_count": 3}

    replay = build_control_plane_audit_sink("https://control.example", None, sender=recovered)
    assert await replay.flush_once()
    assert batches[-1] == ["decision-1", "decision-2", "decision-3"]
    assert replay.health()["backlog_bytes"] == 0
