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


@pytest.mark.asyncio
async def test_strict_admission_reuses_identical_batch_on_storage_503(tmp_path, monkeypatch):
    import httpx

    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    sent = []

    async def sender(payload, headers):
        sent.append(payload)
        if len(sent) == 1:
            httpx.Response(503, request=httpx.Request("POST", "https://control.example")).raise_for_status()
        return {"duplicate_alert_count": 1, "durable_duplicate_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=sender)
    await sink.admit_before_tool_execution(_event(1))
    assert len(sent) == 2 and sent[0] == sent[1]
    assert sent[0]["idempotency_key"]
    assert not sink.health()["backlog_bytes"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 409, 429, 503, 200])
async def test_rejected_or_indeterminate_receipt_stays_pending(tmp_path, monkeypatch, status):
    import httpx

    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    attempts = []

    async def sender(payload, headers):
        attempts.append(payload)
        httpx.Response(status, headers={"Retry-After": "120"}, request=httpx.Request("POST", "https://control.example")).raise_for_status()
        return {"accepted_alert_count": 1, "durable_conflict_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=sender)
    with pytest.raises(GatewayAuditDeliveryUnavailableError):
        await sink.admit_before_tool_execution(_event(1))
    assert len(attempts) == 1 and sink.health()["backlog_bytes"] > 0


@pytest.mark.asyncio
async def test_cancellation_during_receipt_retry_restores_detached_claim(tmp_path, monkeypatch):
    import httpx

    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    started = asyncio.Event()
    batches = []

    async def sender(payload, headers):
        batches.append(payload)
        if len(batches) == 1:
            started.set()
            raise httpx.ReadTimeout("offline")
        return {"accepted_alert_count": 1, "durable_accepted_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=sender)
    task = asyncio.create_task(sink.admit_before_tool_execution(_event(1)))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert sink.health()["backlog_bytes"] > 0
    assert await sink.flush_once()
    assert len(batches) == 2 and batches[0] == batches[1]


@pytest.mark.asyncio
async def test_first_post_decision_returns_after_local_persistence_during_stall(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    started = asyncio.Event()
    release = asyncio.Event()

    async def stalled(payload, headers):
        started.set()
        await release.wait()
        return {"accepted_alert_count": 1, "durable_accepted_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=stalled)
    await sink.start()
    try:
        await asyncio.wait_for(sink(_event(1)), 1)
        await asyncio.wait_for(started.wait(), 1)
        assert sink.health()["backlog_bytes"] > 0
        release.set()
        assert await sink.flush_once()
        assert sink.health()["backlog_bytes"] == 0
    finally:
        release.set()
        await sink.aclose()


@pytest.mark.asyncio
async def test_extended_receipt_window_reuses_key_after_five_outages(monkeypatch):
    import httpx

    from agent_bom import config
    from agent_bom.runtime import gateway_audit_retry

    monkeypatch.setattr(config, "FAILOVER_GRACE_SECONDS", 60, raising=False)
    delays = []
    payload = {"idempotency_key": "key"}

    async def pause(delay):
        delays.append(delay)

    async def sender(batch, headers):
        assert batch is payload
        if len(delays) < 5:
            raise httpx.ReadTimeout("timeout")
        return {"durable_accepted_count": 1}

    monkeypatch.setattr(gateway_audit_retry.asyncio, "sleep", pause)
    assert await gateway_audit_retry.send_for_receipt(sender, payload, {}) == {"durable_accepted_count": 1}
    assert delays == [1, 2, 4, 5, 5]


@pytest.mark.asyncio
async def test_concurrent_admissions_share_the_outage_window(tmp_path, monkeypatch):
    import httpx

    from agent_bom import config
    from agent_bom.runtime import gateway_audit

    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(config, "FAILOVER_GRACE_SECONDS", 0.4)
    loop = asyncio.get_running_loop()

    async def exhausted(sender, payload, headers):
        await asyncio.sleep(0.3)
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(gateway_audit, "send_for_receipt", exhausted)
    sink = build_control_plane_audit_sink("https://control.example", None)
    began = loop.time()
    results = await asyncio.gather(*(sink.admit_before_tool_execution(_event(n)) for n in range(6)), return_exceptions=True)
    assert all(isinstance(result, GatewayAuditDeliveryUnavailableError) for result in results)
    # Serialized windows would take at least 0.3 s for each attempt before the circuit opens.
    assert loop.time() - began < 0.6

    delivered = []

    async def recovered(payload, headers):
        delivered.extend(event["event_id"] for event in payload["alerts"])
        return {"accepted_alert_count": len(payload["alerts"]), "durable_accepted_count": len(payload["alerts"])}

    replay = build_control_plane_audit_sink("https://control.example", None, sender=recovered)
    assert await replay.flush_once()
    assert sorted(delivered) == [f"decision-{n}" for n in range(6)]


@pytest.mark.asyncio
async def test_admission_queued_behind_a_slow_success_still_needs_its_own_receipt(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    started, release, sent = asyncio.Event(), asyncio.Event(), []

    async def sender(payload, headers):
        sent.append([event["event_id"] for event in payload["alerts"]])
        started.set()
        await release.wait()
        return {"accepted_alert_count": 1, "durable_accepted_count": 1}

    sink = build_control_plane_audit_sink("https://control.example", None, sender=sender)
    first = asyncio.create_task(sink.admit_before_tool_execution(_event(1)))
    await asyncio.wait_for(started.wait(), 2)
    second = asyncio.create_task(sink.admit_before_tool_execution(_event(2)))
    await asyncio.sleep(0)
    assert not second.done()
    release.set()
    await asyncio.wait_for(asyncio.gather(first, second), 2)
    assert sent == [["decision-1"], ["decision-2"]]
