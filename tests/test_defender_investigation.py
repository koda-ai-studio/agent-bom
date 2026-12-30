"""Exercise the control plane with a real ledger and fleet, no provider traffic."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_bom.api.fleet_store import FleetAgent, FleetLifecycleState, InMemoryFleetStore
from agent_bom.api.gateway_activity_store import InMemoryGatewayActivityStore, set_gateway_activity_store
from agent_bom.api.policy_store import InMemoryPolicyStore
from agent_bom.api.server import app
from agent_bom.api.stores import set_fleet_store, set_policy_store
from tests.test_gateway_activity_ledger import _record

URL = "/v1/gateway/defender"


@pytest.fixture
def incident():
    ledger = InMemoryGatewayActivityStore(max_events_per_tenant=25)
    fleet = InMemoryFleetStore()
    policies = InMemoryPolicyStore()
    for agent in ("agent-a", "agent-b"):
        fleet.put(
            FleetAgent(
                agent_id=agent, name="shared", agent_type="custom", tenant_id="default", lifecycle_state=FleetLifecycleState.APPROVED
            )
        )
    ledger.append_batch([_record("foreign", tenant_id="other")])
    ledger.append_batch(
        [
            _record("evt-1", tenant_id="default"),
            _record("evt-2", tenant_id="default", agent_id="agent-b"),
            _record("evt-3", tenant_id="default", event_type="gateway.tool_call.blocked", decision="deny"),
        ]
    )
    set_gateway_activity_store(ledger)
    set_fleet_store(fleet)
    set_policy_store(policies)
    try:
        yield TestClient(app), ledger, fleet, policies
    finally:
        set_gateway_activity_store(None)
        set_fleet_store(None)
        set_policy_store(None)


def ref(row):
    return {"ordinal": row["ingest_ordinal"], "digest": row["event_digest"]}


def test_defender_reads_bounded_tenant_history_and_prevents_stale_replay(incident):
    client, ledger, *_ = incident
    result = client.get(URL, params={"limit": 2})
    assert result.status_code == 200, result.text
    data = result.json()
    assert [e["event_id"] for e in data["events"]] == ["evt-3", "evt-2"]
    ledger.append_batch([_record("evt-4", tenant_id="default")])
    older = client.get(URL, params={"before": data["older_than"]}).json()
    assert [e["event_id"] for e in older["events"]] == ["evt-1"]
    assert older["older_than"] is None
    chosen = ref(data["events"][0])
    assert client.post(URL + "/retest", json={**chosen, "ordinal": 2}).status_code == 409
    assert client.post(URL + "/retest", json={**chosen, "tenant_id": "other"}).status_code == 422
    assert client.get(URL, params={"limit": 999999}).status_code == 422


def test_quarantine_retest_requires_exact_policy_and_live_fleet_state(incident):
    client, _, _, policies = incident
    events = client.get(URL).json()["events"]

    def probe(i=0):
        response = client.post(URL + "/retest", json=ref(events[i]))
        assert response.status_code == 200, response.text
        return response.json()

    assert probe()["outcome"] == "not_quarantined"
    assert client.post("/v1/fleet/agent-a/quarantine").status_code == 200
    proof = probe()
    assert proof["outcome"] == "policy_verified"
    assert proof["agent_id"] == "agent-a"
    assert proof["tool"] == "read_file"
    assert proof["control_allowed"] and proof["target_denied"]
    assert probe(1)["outcome"] == "not_quarantined"
    policy = policies.list_policies(tenant_id="default")[0]
    policy.bound_agents = ["agent-b"]
    policies.put_policy(policy)
    assert probe()["outcome"] == "inconclusive"
    assert client.put("/v1/fleet/agent-a/state", json={"state": "approved"}).status_code == 200
    assert probe()["outcome"] == "not_quarantined"


def test_ai_prioritizes_only_available_checks_without_identifiers(incident, monkeypatch):
    from agent_bom.ai_components import providers
    from agent_bom.api.routes import defender

    client, *_ = incident
    payload = ref(client.get(URL).json()["events"][0])
    calls = []

    async def select(prompt, model, **kwargs):
        calls.append(prompt)
        assert kwargs["budget"].max_calls == 1
        return '{"order":["identity","policy","activity"]}'

    monkeypatch.setattr(providers, "_call_llm", select)
    monkeypatch.setattr(defender, "control_plane_decision", lambda _: type("Decision", (), {"enabled": False})())
    assert client.post(URL + "/brief", json=payload).status_code == 409
    assert not calls
    monkeypatch.setattr(defender, "control_plane_decision", lambda _: type("Decision", (), {"enabled": True})())
    monkeypatch.setattr(defender, "control_plane_model", lambda _: "ollama/test")
    monkeypatch.setattr(defender, "consume_explain_allowance", lambda _: None)
    result = client.post(URL + "/brief", json=payload)
    assert result.status_code == 200, result.text
    assert result.json()["order"] == ["identity", "policy", "activity"]
    assert len(calls) == 1 and "agent-a" not in calls[0] and "read_file" not in calls[0]

    async def invalid(*args, **kwargs):
        return '{"order":["quarantine","policy","activity"]}'

    monkeypatch.setattr(providers, "_call_llm", invalid)
    assert client.post(URL + "/brief", json=payload).status_code == 503


def test_contain_requires_pinned_event_and_current_exact_fleet_target(incident):
    client, ledger, fleet, policies = incident
    event = client.get(URL).json()["events"][0]
    agent = fleet.get("agent-a", tenant_id="default")
    target = {**ref(event), "agent_id": "agent-a", "updated_at": agent.updated_at}
    for changed in ({"agent_id": "agent-b"}, {"updated_at": "stale"}, {"digest": "0" * 64}):
        assert client.post(URL + "/contain", json={**target, **changed}).status_code == 409
    assert not policies.list_policies(tenant_id="default")
    assert client.post(URL + "/contain", json=target).status_code == 200
    assert client.post(URL + "/contain", json=target).status_code == 409
    assert client.post(URL + "/retest", json=ref(event)).json()["outcome"] == "policy_verified"
    ledger.append_batch([_record(f"recent-{i}", tenant_id="default") for i in range(26)])
    assert client.post(URL + "/retest", json=ref(event)).status_code == 409


def test_viewer_and_development_evidence_cannot_change_fleet(incident, monkeypatch):
    client, ledger, fleet, policies = incident
    ledger.append_batch([_record("dev", tenant_id="default", development_mode=True)])
    agent = fleet.get("agent-a", tenant_id="default")
    dev, normal = client.get(URL).json()["events"][:2]
    target = {"agent_id": "agent-a", "updated_at": agent.updated_at}
    assert client.post(URL + "/contain", json={**ref(dev), **target}).status_code == 409
    monkeypatch.setenv("AGENT_BOM_NO_AUTH_ROLE", "viewer")
    assert client.get(URL + "/cases").status_code == 403
    for path in ("/retest", "/brief", "/contain", "/cases"):
        body = {**ref(normal), **(target if path == "/contain" else {})}
        assert client.post(URL + path, json=body).status_code == 403
    assert not policies.list_policies(tenant_id="default")


def test_retest_never_verifies_a_disabled_or_monitor_only_policy(incident):
    from agent_bom.api.policy_store import PolicyMode

    client, _, _, policies = incident
    selected = ref(client.get(URL).json()["events"][0])
    assert client.post("/v1/fleet/agent-a/quarantine").status_code == 200
    policy = policies.list_policies(tenant_id="default")[0]
    policy.enabled = False
    policies.put_policy(policy)
    assert client.post(URL + "/retest", json=selected).json()["outcome"] == "inconclusive"
    policy.enabled = True
    policy.mode = PolicyMode.AUDIT
    policies.put_policy(policy)
    assert client.post(URL + "/retest", json=selected).json()["outcome"] == "inconclusive"


def test_retest_rejects_ambiguous_additional_bindings(incident):
    client, _, _, policies = incident
    selected = ref(client.get(URL).json()["events"][0])
    assert client.post("/v1/fleet/agent-a/quarantine").status_code == 200
    policy = policies.list_policies(tenant_id="default")[0]
    policy.bound_environments = ["production"]
    policies.put_policy(policy)
    assert client.post(URL + "/retest", json=selected).json()["outcome"] == "inconclusive"


def test_decommission_after_review_prevents_policy_creation(incident, monkeypatch):
    from agent_bom.api.routes import defender

    client, _, fleet, policies = incident
    event = client.get(URL).json()["events"][0]
    current = fleet.get("agent-a", tenant_id="default")
    request = {**ref(event), "agent_id": "agent-a", "updated_at": current.updated_at}

    def concurrent_change(*args, **kwargs):
        fleet.update_state("agent-a", FleetLifecycleState.DECOMMISSIONED, tenant_id="default")

    monkeypatch.setattr(defender, "log_action", concurrent_change)
    assert client.post(URL + "/contain", json=request).status_code == 409
    assert fleet.get("agent-a", tenant_id="default").lifecycle_state == FleetLifecycleState.DECOMMISSIONED
    assert not policies.list_policies(tenant_id="default")


def test_case_receipt_survives_reopen_and_rejects_unrelated_evidence(incident, tmp_path, monkeypatch):
    from agent_bom.api import audit_log, scan_finding_read

    client, _, _, _ = incident
    db = str(tmp_path / "audit.db")
    monkeypatch.setattr(audit_log, "_audit_log", audit_log.SQLiteAuditLog(db))
    rows = [
        {
            "finding_id": "issue-a",
            "severity": "high",
            "status": "resolved",
            "resolved_at": "2026-12-24T00:00:00Z",
            "resolved_by_scan_id": "scan-b",
        }
    ]
    monkeypatch.setattr(scan_finding_read, "iter_tenant_scan_spine_findings", lambda tenant, **kw: rows if tenant == "default" else [])
    monkeypatch.setattr("agent_bom.api.routes.defender._case_bulk_rows", lambda tenant: [])
    selection = ref(client.get(URL).json()["events"][0])
    endpoint = URL + "/cases"
    assert client.get(endpoint).status_code == 200
    assert client.post(endpoint, json={**selection, "finding_id": "foreign"}).status_code == 404
    assert client.post(endpoint, json={**selection, "finding_id": "issue-a", "ordinal": 2}).status_code == 409
    assert client.post(endpoint, json={**selection, "finding_id": "issue-a", "outcome": "policy_verified"}).status_code == 422
    assert client.post("/v1/fleet/agent-a/quarantine").status_code == 200
    saved = client.post(endpoint, json={**selection, "finding_id": "issue-a"})
    assert saved.status_code == 200, saved.text
    audit_log.log_action("gateway.defender_case", tenant_id="foreign", finding_id="other")
    audit_log.set_audit_log(audit_log.SQLiteAuditLog(db))
    records = client.get(endpoint).json()["records"]
    assert len(records) == 1
    case = records[0]
    assert case["finding_id"] == "issue-a" and case["outcome"] == "policy_verified"
    assert case["event_id"] == "evt-3" and case["record_hash"] == selection["digest"]
    assert case["resolved_by_scan_id"] == "scan-b"
    assert case["agent_id"] == "agent-a" and case["policy_id"]
    assert client.get(endpoint, params={"offset": 1}).json()["records"] == []
    rows.append(dict(rows[0]))
    assert client.post(endpoint, json={**selection, "finding_id": "issue-a"}).status_code == 409
    rows.pop()
    rows[0]["status"] = "reopened"
    assert client.post(endpoint, json={**selection, "finding_id": "issue-a"}).status_code == 200
    assert client.get(endpoint).json()["records"][0]["resolved_by_scan_id"] is None
    bulk = dict(rows.pop(), status="resolved")
    monkeypatch.setattr("agent_bom.api.routes.defender._case_bulk_rows", lambda tenant: [bulk])
    assert client.post(endpoint, json={**selection, "finding_id": "issue-a"}).status_code == 200
    assert client.get(endpoint).json()["records"][0]["resolved_by_scan_id"] is None


def test_containment_resumes_missing_policy_only_with_new_review(incident, monkeypatch):
    client, _, fleet, policies = incident
    selection = ref(client.get(URL).json()["events"][0])

    def current():
        return fleet.get("agent-a", tenant_id="default").updated_at

    target = {**selection, "agent_id": "agent-a", "updated_at": current()}

    def offline(*args, **kwargs):
        raise RuntimeError("private failure")

    with monkeypatch.context() as patch:
        patch.setattr(policies, "put_policy", offline)
        response = client.post(URL + "/contain", json=target)
        assert response.status_code == 503 and "private failure" not in response.text
    assert current() != target["updated_at"]
    assert client.post(URL + "/contain", json=target).status_code == 409
    refreshed = {**target, "updated_at": current()}
    assert client.post(URL + "/contain", json=refreshed).status_code == 200
    assert client.post(URL + "/retest", json=selection).json()["outcome"] == "policy_verified"
    assert client.post(URL + "/contain", json=refreshed).status_code == 409


def test_case_lookup_pages_bulk_and_rejects_ambiguous_records(monkeypatch):
    from types import SimpleNamespace

    from fastapi import HTTPException

    from agent_bom.api import compliance_hub_store, scan_finding_read
    from agent_bom.api.routes import defender

    def page(tenant, *, limit, offset, origin, sort, include_total):
        assert tenant == "scope" and origin == "bulk_ingest" and sort == "ordinal" and not include_total
        assert 0 < limit <= 500
        return ([{"finding_id": "same"}] + [{}] * (limit - 1) if offset == 0 else [{"id": "same"}]), None

    monkeypatch.setattr(compliance_hub_store, "get_compliance_hub_store", lambda: SimpleNamespace(list_page=page))
    monkeypatch.setattr(scan_finding_read, "iter_tenant_scan_spine_findings", lambda *a, **kw: [])
    with pytest.raises(HTTPException) as error:
        defender._case_finding("scope", "same")
    assert error.value.status_code == 409


def test_case_lookup_reconciles_only_matching_scan_ids(monkeypatch):
    from agent_bom.api import scan_finding_read as read

    target = {"finding_id": "selected"}
    monkeypatch.setattr(read, "current_scan_rows_with_lifecycle", lambda *_: [{"id": "different"}] * 2000 + [target])

    def reconcile(rows, tenant, **kwargs):
        assert rows == [target] and tenant == "scope"
        return rows

    monkeypatch.setattr(read.findings_current, "scan_only_findings", reconcile)
    assert read.iter_tenant_scan_spine_findings("scope", finding_key="selected", sanitize=False) == [target]
