"""``/v1/findings/crypto-summary`` reconciles with the Crypto lane and labels its bounds.

Finding counts come from the same current-finding stream the lane lists, so
every cell drills into a list of exactly that many occurrences. Post-quantum
uses are inventory, not findings; they are counted from the current scans'
CBOM blocks and labelled as such.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from agent_bom.api.server import app
from agent_bom.cbom.findings import crypto_findings
from agent_bom.models import AIBOMReport
from agent_bom.output.json_fmt import to_json
from tests.api.test_findings_crypto_filters_api import crypto_and_cve_findings, crypto_block
from tests.api.test_scan_job_sla_history import get_rows, job
from tests.api.test_scan_job_sla_history import scan_store as history_store  # noqa: F401
from tests.auth_helpers import proxy_headers


@pytest.fixture
def scan_store(history_store):  # noqa: F811 - imported parametrized fixture
    return history_store


def _summary(tenant: str = "history-tenant", **params: object) -> dict:
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant=tenant))
        response = client.get("/v1/findings/crypto-summary", params={"window_days": 0, **params})
    assert response.status_code == 200, response.text
    return response.json()


def _job_with_inventory(month: int, *, tenant: str = "history-tenant", findings=None, block=None):
    row = job(month, tenant=tenant, findings=crypto_and_cve_findings() if findings is None else findings)
    report = AIBOMReport(agents=[], blast_radii=[], findings=[])
    report.ai_inventory_data = {"crypto_bom": block or crypto_block()}
    row.result = {**row.result, "ai_inventory": to_json(report)["ai_inventory"]}
    return row


def _cell(body: dict, family: str) -> dict:
    return next(item for item in body["findings"]["by_family"] if item["family"] == family)


def test_finding_counts_by_family_and_class_reconcile_with_the_lane(scan_store) -> None:
    scan_store.put(_job_with_inventory(9))
    body = _summary()
    findings = body["findings"]
    assert findings["total"] == len(get_rows(lane="crypto")) == 4
    assert findings["by_class"] == {"weak-now": 2, "vulnerable-to-quantum": 2}
    assert [item["family"] for item in findings["by_family"]] == ["rsa", "ecc", "dh", "dsa", "hash", "symmetric", "pq", "protocol", "other"]
    assert _cell(body, "rsa") == {"family": "rsa", "weak-now": 1, "vulnerable-to-quantum": 1, "total": 2}
    assert _cell(body, "hash") == {"family": "hash", "weak-now": 1, "vulnerable-to-quantum": 0, "total": 1}
    assert _cell(body, "ecc")["vulnerable-to-quantum"] == 1
    for item in findings["by_family"]:
        for klass in ("weak-now", "vulnerable-to-quantum"):
            assert item[klass] == len(get_rows(crypto_family=item["family"], crypto_class=klass))
    assert body["approximate"] is False and body["warnings"] == []


def test_inventory_counts_post_quantum_uses_that_are_never_findings(scan_store) -> None:
    scan_store.put(_job_with_inventory(9))
    inventory = _summary()["inventory"]
    assert inventory["scans"] == 1 and inventory["assets"] == 6
    assert inventory["by_class"]["pq-ready"] == 1 and inventory["by_class"]["not-affected"] == 1
    assert inventory["by_class"]["weak-now"] == 2 and inventory["by_class"]["vulnerable-to-quantum"] == 2
    pq = next(item for item in inventory["by_family"] if item["family"] == "pq")
    assert pq["pq-ready"] == 1 and pq["total"] == 1


def test_affected_agents_and_servers_are_counted_from_finding_links(scan_store) -> None:
    linked = crypto_findings({"crypto_bom": crypto_block()})
    for finding in linked[:3]:
        finding.affected_servers, finding.affected_agents = ["keysvc"], ["desk"]
    linked[0].affected_servers = ["keysvc", "signer"]
    scan_store.put(_job_with_inventory(9, findings=linked))
    affected = _summary()["affected"]
    assert affected["servers"] == [{"name": "keysvc", "count": 3}, {"name": "signer", "count": 1}]
    assert affected["agents"] == [{"name": "desk", "count": 3}]
    assert affected["unlinked"] == 1


def test_summary_is_tenant_scoped(scan_store) -> None:
    scan_store.put(_job_with_inventory(9, tenant="other-tenant"))
    body = _summary()
    assert body["findings"]["total"] == 0 and body["inventory"]["assets"] == 0
    assert _summary(tenant="other-tenant")["findings"]["total"] == 4


def test_a_bound_hit_is_labelled_approximate(scan_store, monkeypatch) -> None:
    from agent_bom.api import crypto_summary

    monkeypatch.setattr(crypto_summary, "MAX_FINDINGS", 2)
    monkeypatch.setattr(crypto_summary, "MAX_INVENTORY_ASSETS_PER_SCAN", 3)
    scan_store.put(_job_with_inventory(9))
    body = _summary()
    assert body["approximate"] is True and body["findings"]["total"] == 2
    assert body["inventory"]["approximate"] is True and body["inventory"]["assets"] == 3
    assert body["warnings"]


def test_empty_estate_returns_zeroes_not_an_error(scan_store) -> None:
    body = _summary()
    assert body["findings"]["total"] == 0 and body["inventory"]["scans"] == 0
    assert all(item["total"] == 0 for item in body["findings"]["by_family"])


def test_summary_rejects_unknown_query_parameters(scan_store) -> None:
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        assert client.get("/v1/findings/crypto-summary", params={"lane": "x"}).status_code == 422
        assert client.get("/v1/findings/crypto-summary", params={"window_days": -1}).status_code == 422


def test_summary_is_not_public_and_needs_finding_read() -> None:
    from agent_bom.api.route_policy import public_operation, required_role, required_scope

    assert not public_operation("GET", "/v1/findings/crypto-summary")
    assert required_role("GET", "/v1/findings/crypto-summary") == "viewer"
    assert required_scope("GET", "/v1/findings/crypto-summary") == "finding:read"
