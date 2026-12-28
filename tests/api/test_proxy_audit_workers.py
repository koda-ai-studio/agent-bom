"""A slow database must not block the event loop handling other replicas' requests."""

import threading
from types import SimpleNamespace

import pytest

from agent_bom.api import audit_log
from agent_bom.api.routes import proxy


@pytest.mark.asyncio
async def test_audit_receipts_and_shared_replay_store_run_off_loop(monkeypatch):
    loop_thread = threading.get_ident()
    calls = []

    def record(name):
        def call(*args, **kwargs):
            calls.append((name, threading.get_ident() == loop_thread))

        return call

    store = SimpleNamespace(get=record("lookup"), put=record("commit"))
    monkeypatch.setattr(proxy, "_get_idempotency_store", lambda: store)
    monkeypatch.setattr(audit_log, "log_action", record("receipt"))
    request = SimpleNamespace(state=SimpleNamespace(tenant_id="team", api_key_name="proxy-client"))
    body = proxy.ProxyAuditIngestRequest(source_id="worker", session_id="run", idempotency_key="batch")
    assert (await proxy.ingest_proxy_audit(request, body))["ingested"]
    assert calls == [("lookup", False), ("receipt", False), ("commit", False)]
