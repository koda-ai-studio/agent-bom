"""``/v1/findings/crypto-assets`` pages the current scans' crypto inventory with facets that reconcile with it.

The Inventory Cryptography tab reads one response: the facet cards, the total
and the page come from the same bounded, deduplicated asset set, so a card
count is always the table total after clicking it.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from agent_bom.api.server import app
from agent_bom.cbom.findings import crypto_finding_id, crypto_findings
from agent_bom.cbom.models import CryptoAsset
from tests.api.test_crypto_summary_api import _job_with_inventory
from tests.api.test_findings_crypto_filters_api import crypto_block
from tests.api.test_scan_job_sla_history import get_rows
from tests.api.test_scan_job_sla_history import scan_store as history_store  # noqa: F401
from tests.auth_helpers import proxy_headers


@pytest.fixture
def scan_store(history_store):  # noqa: F811 - imported parametrized fixture
    return history_store


def _assets(tenant: str = "history-tenant", status: int = 200, **params: object) -> dict:
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant=tenant))
        response = client.get("/v1/findings/crypto-assets", params={"window_days": 0, **params})
    assert response.status_code == status, response.text
    return response.json()


def _linked_job():
    linked = crypto_findings({"crypto_bom": crypto_block()})
    for finding in linked:
        if finding.evidence.get("variant") in {"RSA-1024", "ECDH"}:
            finding.affected_servers, finding.affected_agents = ["keysvc"], ["desk"]
    return _job_with_inventory(9, findings=linked)


def test_every_inventory_asset_is_listed_including_post_quantum_uses(scan_store) -> None:
    scan_store.put(_job_with_inventory(9))
    body = _assets()
    assert body["total"] == 6 and len(body["assets"]) == 6 and body["has_more"] is False
    assert [row["classification"] for row in body["assets"]][:2] == ["weak-now", "weak-now"]
    pq = next(row for row in body["assets"] if row["family"] == "pq")
    assert (pq["variant"], pq["classification"], pq["finding_id"]) == ("ML-KEM-768", "pq-ready", None)
    rsa = next(row for row in body["assets"] if row["variant"] == "RSA-1024")
    asset = CryptoAsset.from_dict(crypto_block()["assets"][0])
    assert rsa["finding_id"] == crypto_finding_id(asset)
    assert (rsa["file"], rsa["line"], rsa["primitive"]) == ("svc/keys.py", 3, "pke")
    assert rsa["last_seen"]


def test_facets_reconcile_with_the_filtered_totals(scan_store) -> None:
    scan_store.put(_linked_job())
    body = _assets()
    facets = body["facets"]
    assert facets["by_class"]["pq-ready"] == 1 and facets["by_class"]["weak-now"] == 2
    for klass, count in facets["by_class"].items():
        assert _assets(crypto_class=klass)["total"] == count
    for item in facets["by_family"]:
        assert _assets(crypto_family=item["family"])["total"] == item["count"]
    assert facets["servers"] == [{"name": "keysvc", "count": 2}]
    assert facets["agents"] == [{"name": "desk", "count": 2}]
    assert _assets(server="keysvc")["total"] == 2 and _assets(agent="desk")["total"] == 2
    linked = _assets(server="keysvc")["assets"]
    assert {row["variant"] for row in linked} == {"RSA-1024", "ECDH"}
    assert all(row["servers"] == ["keysvc"] and row["agents"] == ["desk"] for row in linked)
    lane_ids = {row["id"] for row in get_rows(lane="crypto")}
    assert {row["occurrence_id"] for row in _assets(crypto_class="weak-now")["assets"]} <= lane_ids


def test_search_and_pagination_are_bounded(scan_store) -> None:
    scan_store.put(_job_with_inventory(9))
    assert {row["variant"] for row in _assets(q="rsa")["assets"]} == {"RSA", "RSA-1024"}
    assert _assets(q="KEYS.PY")["total"] == 6
    first = _assets(limit=4)
    second = _assets(limit=4, offset=4)
    assert first["has_more"] is True and second["has_more"] is False
    keys = [row["key"] for row in first["assets"] + second["assets"]]
    assert len(keys) == len(set(keys)) == 6
    _assets(status=422, limit=500)
    _assets(status=422, crypto_class="harmless")
    _assets(status=422, q="x" * 201)
    _assets(status=422, unknown="1")


def test_assets_are_deduplicated_across_current_scans_and_tenant_scoped(scan_store) -> None:
    scan_store.put(_job_with_inventory(9))
    scan_store.put(_job_with_inventory(9, tenant="other-tenant", block={**crypto_block(), "assets": crypto_block()["assets"][:1]}))
    assert _assets()["total"] == 6
    assert _assets(tenant="other-tenant")["total"] == 1
    assert _assets(tenant="nobody")["total"] == 0


def test_a_bound_hit_is_labelled_approximate(scan_store, monkeypatch) -> None:
    from agent_bom.api import crypto_assets

    monkeypatch.setattr(crypto_assets, "MAX_ASSETS", 3)
    scan_store.put(_job_with_inventory(9))
    body = _assets()
    assert body["approximate"] is True and body["total"] == 3 and body["warnings"]


def test_crypto_assets_route_needs_finding_read() -> None:
    from agent_bom.api.route_policy import public_operation, required_role, required_scope

    assert not public_operation("GET", "/v1/findings/crypto-assets")
    assert required_role("GET", "/v1/findings/crypto-assets") == "viewer"
    assert required_scope("GET", "/v1/findings/crypto-assets") == "finding:read"


def test_links_join_on_the_report_scan_id_a_pushed_job_carries(scan_store) -> None:
    pushed = _linked_job()
    pushed.result = {**pushed.result, "scan_id": "report-scan-1"}
    scan_store.put(pushed)
    body = _assets(server="keysvc")
    assert body["total"] == 2 and {row["scan_id"] for row in body["assets"]} == {"report-scan-1"}
    assert all(row["occurrence_id"] for row in body["assets"])
