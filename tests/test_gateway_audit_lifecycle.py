"""Characterize tenant audit recovery across cancellation and reconstruction."""

import asyncio

import pytest

from agent_bom.gateway_server import build_control_plane_audit_sink


@pytest.mark.asyncio
async def test_cancelled_tenant_delivery_replays_same_batch_after_reconstruction(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    started = asyncio.Event()
    attempts = []

    async def interrupted(payload, headers):
        attempts.append((payload, headers))
        started.set()
        await asyncio.Event().wait()

    first = build_control_plane_audit_sink("https://control.example", "first-credential", tenant_id="tenant-a", sender=interrupted)
    event = {"tenant_id": "tenant-a", "action": "gateway.policy_blocked", "event_id": "decision-one"}
    task = asyncio.create_task(first(event))
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await first.aclose()

    async def acknowledge(payload, headers):
        attempts.append((payload, headers))
        return {"accepted_alert_count": len(payload["alerts"]), "durable_accepted_count": len(payload["alerts"])}

    other = build_control_plane_audit_sink("https://control.example", "other-credential", tenant_id="tenant-b", sender=acknowledge)
    assert await other.flush_once()
    assert len(attempts) == 1
    restarted = build_control_plane_audit_sink("https://control.example", "rotated-credential", tenant_id="tenant-a", sender=acknowledge)
    assert await restarted.flush_once()
    assert attempts[0][0] == attempts[1][0]
    assert attempts[1][1]["Authorization"] == "Bearer rotated-credential"
    assert restarted.health()["backlog_bytes"] == 0
    assert await restarted.flush_once()
    assert len(attempts) == 2
    await restarted.aclose()
    await other.aclose()


@pytest.mark.asyncio
async def test_failed_local_restore_replays_without_process_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    batches = []

    async def send(payload, headers):
        batches.append(payload["alerts"])
        if len(batches) == 1:
            monkeypatch.setattr(store, "_atomic_write_locked", fail_write)
            raise ConnectionError()
        return {"accepted_alert_count": 1, "durable_accepted_count": 1}

    def fail_write(*args):
        raise OSError()

    from agent_bom.runtime.gateway_audit import GatewayAuditDeliveryUnavailableError

    sink = build_control_plane_audit_sink("https://control.example", None, sender=send)
    store = sink._delivery_state.store
    original = store._atomic_write_locked
    with pytest.raises(GatewayAuditDeliveryUnavailableError):
        await sink({"tenant_id": "default", "event_id": "decision-one", "action": "gateway.policy_blocked"})
    assert sink.health()["backlog_bytes"] > 0
    monkeypatch.setattr(store, "_atomic_write_locked", original)
    await sink.start()
    try:
        assert batches == [batches[0], batches[0]]
        assert sink.health()["backlog_bytes"] == 0
    finally:
        await sink.aclose()
