"""Blocking spend reads must leave the relay loop free to serve other requests."""

import threading
from types import SimpleNamespace

import pytest

from agent_bom.api import cost_owner, cost_store
from agent_bom.api import gateway_relay_admission as admission


@pytest.mark.asyncio
async def test_spend_checks_preserve_order_without_blocking_relay(monkeypatch):
    loop = threading.get_ident()
    calls = []

    def check(name, result):
        def run(*args):
            calls.append((name, threading.get_ident() == loop))
            return result

        return run

    monkeypatch.setattr(cost_store, "get_cost_store", check("store", object()))
    monkeypatch.setattr(cost_store, "check_budget_enforcement", check("agent", (False, None, 0)))
    monkeypatch.setattr(cost_store, "check_cost_center_budget_enforcement", check("center", (False, None, 0)))
    monkeypatch.setattr(cost_owner, "enforce_owner_budget", check("owner", (False, None, 0, "", "")))
    monkeypatch.setattr(admission, "_agent_cost_anomaly", check("anomaly", (False, "")))
    ctx = SimpleNamespace(tenant_id="team", source_agent="worker", request=SimpleNamespace(headers={"x-cost-center": "cost"}), message={})
    runtime = SimpleNamespace(settings=SimpleNamespace(anomaly_enforcement_mode="warn"))
    for stage in (
        admission.enforce_agent_budget,
        admission.enforce_cost_center_budget,
        admission.enforce_owner_budget,
        admission.enforce_anomaly,
    ):
        assert await stage(runtime, ctx) is None
    assert calls == [(name, False) for name in ("store", "agent", "store", "center", "store", "owner", "anomaly")]
