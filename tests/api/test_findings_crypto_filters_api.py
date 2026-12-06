"""``/v1/findings`` serves the Crypto lane and filters it by readiness class and algorithm family.

The filters use the predicate the scan rows and the hub rows share
(``row_matches_scope``), so a bulk-ingested crypto finding filters exactly like
a scanned one, and the lane tab count reconciles with the lane's list.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from agent_bom.api.server import app
from agent_bom.cbom.findings import crypto_findings
from agent_bom.finding import Asset, Finding, FindingSource, FindingType
from tests.api.test_scan_job_sla_history import get_rows, job
from tests.api.test_scan_job_sla_history import scan_store as history_store  # noqa: F401
from tests.auth_helpers import proxy_headers


@pytest.fixture
def scan_store(history_store):  # noqa: F811 - imported parametrized fixture
    return history_store


def _asset(algorithm: str, primitive: str, line: int, classification: str, **extra: object) -> dict:
    base = {"asset_type": "algorithm", "algorithm": algorithm, "primitive": primitive, "file": "svc/keys.py", "line": line}
    return {**base, "api": f"call.{algorithm}", "language": "python", "classification": classification, "reasons": ["x"], **extra}


def crypto_block() -> dict:
    return {
        "root": "",
        "files_scanned": 3,
        "assets": [
            _asset("RSA", "pke", 3, "weak-now", key_size=1024),
            _asset("MD5", "hash", 4, "weak-now"),
            _asset("ECDH", "key-agree", 5, "vulnerable-to-quantum"),
            _asset("RSA", "signature", 6, "vulnerable-to-quantum"),
            _asset("ML-KEM", "kem", 7, "pq-ready", parameter_set="768"),
            _asset("AES", "block-cipher", 8, "not-affected"),
        ],
    }


def crypto_and_cve_findings() -> list[Finding]:
    cve = Finding(
        finding_type=FindingType.CVE,
        source=FindingSource.MCP_SCAN,
        asset=Asset(name="left-pad", asset_type="package", identifier="pkg:pypi/left-pad@1.0.0"),
        severity="critical",
        cve_id="CVE-2026-1111",
        title="CVE-2026-1111: left-pad@1.0.0",
        evidence={"package_name": "left-pad", "package_version": "1.0.0"},
    )
    return [*crypto_findings({"crypto_bom": crypto_block()}), cve]


def _variants(rows: list[dict]) -> list[str]:
    return sorted(str((row.get("evidence") or {}).get("variant") or row.get("cve_id")) for row in rows)


def test_crypto_lane_lists_only_quantum_readiness_findings(scan_store) -> None:
    scan_store.put(job(9, findings=crypto_and_cve_findings()))
    assert _variants(get_rows()) == ["CVE-2026-1111", "ECDH", "MD5", "RSA", "RSA-1024"]
    assert _variants(get_rows(lane="crypto")) == ["ECDH", "MD5", "RSA", "RSA-1024"]
    assert all(row["lane"] == "crypto" for row in get_rows(lane="crypto"))


def test_class_and_family_filters_narrow_the_lane(scan_store) -> None:
    scan_store.put(job(9, findings=crypto_and_cve_findings()))
    assert _variants(get_rows(crypto_class="weak-now")) == ["MD5", "RSA-1024"]
    assert _variants(get_rows(crypto_class="vulnerable-to-quantum")) == ["ECDH", "RSA"]
    assert _variants(get_rows(crypto_family="rsa")) == ["RSA", "RSA-1024"]
    assert _variants(get_rows(crypto_family="rsa", crypto_class="weak-now")) == ["RSA-1024"]
    assert get_rows(crypto_family="pq") == []  # post-quantum uses are inventory, never findings


def test_lane_tab_counts_include_the_crypto_lane(scan_store) -> None:
    scan_store.put(job(9, findings=crypto_and_cve_findings()))
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        body = client.get("/v1/findings", params={"window_days": 0, "group_occurrences": True, "include_facets": True}).json()
    assert body["facets"]["lane"]["crypto"] == 4
    assert body["facets"]["lane"]["vulnerabilities"] == 1


@pytest.mark.parametrize(("name", "value"), [("crypto_class", "pq-ready"), ("crypto_family", "quantum"), ("crypto_class", "WEAK")])
def test_unknown_crypto_filter_values_are_rejected(scan_store, name: str, value: str) -> None:
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        response = client.get("/v1/findings", params={name: value})
    assert response.status_code == 422


@pytest.mark.parametrize("hub_kind", ["memory", "sqlite"])
def test_bulk_ingested_crypto_rows_filter_through_the_store(scan_store, hub_kind, tmp_path) -> None:
    from agent_bom.api.compliance_hub_store import SQLiteComplianceHubStore, get_compliance_hub_store, set_compliance_hub_store
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant
    from tests._clock_helpers import recent

    if hub_kind == "sqlite":
        set_compliance_hub_store(SQLiteComplianceHubStore(str(tmp_path / "hub.db")))
    rows = [{**finding.to_dict(), "origin": "bulk_ingest"} for finding in crypto_findings({"crypto_bom": crypto_block()})]
    hub = get_compliance_hub_store()
    token = set_current_tenant("history-tenant")
    try:
        hub.add("history-tenant", rows)
        hub.upsert_current_batch("history-tenant", rows, observed_at=recent("2026-09-01T00:00:00Z"), batch_id="b1", source="crypto")
    finally:
        reset_current_tenant(token)
    assert _variants(get_rows(lane="crypto")) == ["ECDH", "MD5", "RSA", "RSA-1024"]
    assert _variants(get_rows(crypto_family="ecc")) == ["ECDH"]
    assert _variants(get_rows(crypto_class="weak-now", crypto_family="hash")) == ["MD5"]
