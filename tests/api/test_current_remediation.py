"""The remediation queue follows current tenant/target findings, not the newest job."""

from datetime import datetime, timezone

import pytest
from starlette.testclient import TestClient

from agent_bom.api.server import app
from tests._clock_helpers import approvable_expiry
from tests.api.test_push_replacement_scope import pushed
from tests.api.test_scan_job_sla_history import scan_store  # noqa: F401
from tests.auth_helpers import proxy_headers


@pytest.fixture(autouse=True)
def fixed_read_clock(monkeypatch):
    """Keep August-October history fixtures inside the tested 90-day window."""
    from agent_bom.api import time_window

    class ReadClock(datetime):
        @classmethod
        def now(cls, tz=None):
            instant = datetime(2026, 10, 1, tzinfo=timezone.utc)
            return instant.astimezone(tz) if tz is not None else instant.replace(tzinfo=None)

    monkeypatch.setattr(time_window, "datetime", ReadClock)


def _plan(tenant="history-tenant"):
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant=tenant))
        response = client.get("/v1/findings/remediation")
    assert response.status_code == 200, response.text
    return response.json()


def test_current_remediation_keeps_other_repo_after_latest_clean_push(scan_store):  # noqa: F811
    earlier = pushed(8, scope="v1:" + "a" * 64)
    earlier.result["findings"][0].update(package="demo-lib", package_version="1.0.0", ecosystem="pypi", fixed_version="2.0.0")
    scan_store.put(earlier)
    scan_store.put(pushed(9, scope="v1:" + "b" * 64, empty=True))
    body = _plan()
    assert body["remediation_plan"][0]["package"] == "demo-lib"
    assert body["remediation_plan"][0]["fixed_version"] == "2.0.0"
    assert _plan("another-tenant")["remediation_plan"] == []
    scan_store.put(pushed(10, scope="v1:" + "a" * 64, empty=True))
    assert _plan()["remediation_plan"] == []


def test_current_suppression_is_visible_and_remediation_tracks_expiry(scan_store, monkeypatch):  # noqa: F811
    from agent_bom.api import stores
    from agent_bom.api.exception_store import InMemoryExceptionStore, VulnException
    from agent_bom.api.suppression_approval import activate_suppression
    from tests.api.test_scan_job_sla_history import get_rows

    exceptions = InMemoryExceptionStore()
    monkeypatch.setattr(stores, "_exception_store", exceptions)
    row = pushed(8, scope="v1:" + "a" * 64)
    row.result["findings"][0].update(package="demo-lib", package_version="1.0.0", fixed_version="2.0.0")
    scan_store.put(row)
    exc = VulnException(vuln_id="CVE-2026-4242", package_name="demo-lib", tenant_id="history-tenant", expires_at=approvable_expiry())
    exceptions.put(exc, tenant_id="history-tenant")
    assert _plan()["remediation_plan"]
    activate_suppression(exc, actor="admin")
    exceptions.put(exc, tenant_id="history-tenant")
    # Suppressed evidence leaves the default open list and its counts, and
    # stays visible under ``all`` and ``suppressed``.
    assert get_rows() == []
    finding = get_rows(status="all")[0]
    assert finding["suppressed"] is True
    assert finding["suppression_id"] == exc.exception_id
    assert finding["status"] == "suppressed"
    assert [row["canonical_id"] for row in get_rows(status="suppressed")] == [finding["canonical_id"]]
    assert _plan()["remediation_plan"] == []
    exc.expires_at = "2020-01-01T00:00:00Z"
    exceptions.put(exc, tenant_id="history-tenant")
    assert not get_rows()[0].get("suppressed", False)
    assert get_rows(status="suppressed") == []
    assert _plan()["remediation_plan"]


def test_current_remediation_requires_finding_read_scope(monkeypatch):
    from agent_bom.api.auth import KeyStore, Role, create_api_key, get_key_store, set_key_store
    from agent_bom.api.server import configure_api
    from tests.auth_helpers import disable_trusted_proxy_env

    disable_trusted_proxy_env()
    old = get_key_store()
    keys = KeyStore()
    raw, key = create_api_key(name="scan-only", role=Role.ADMIN, scopes=["scan:write"], tenant_id="default")
    keys.add(key)
    set_key_store(keys)
    monkeypatch.delenv("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", raising=False)
    configure_api(api_key=None, allow_unauthenticated=False)
    try:
        with TestClient(app) as client:
            assert client.get("/v1/findings/remediation").status_code in (401, 403)
            assert client.get("/v1/findings/remediation", headers={"X-API-Key": raw}).status_code == 403
    finally:
        set_key_store(old)
        configure_api(api_key=None)


def test_remediation_skips_full_job_reads_on_sqlite_and_does_not_query_graph(scan_store, monkeypatch):  # noqa: F811
    from unittest.mock import Mock

    from agent_bom.api import finding_page_read
    from agent_bom.api.store import SQLiteJobStore

    row = pushed(8, scope="v1:" + "a" * 64)
    template = row.result["findings"][0]
    row.result["findings"] = [
        {
            **template,
            "id": f"finding-{i}",
            "canonical_id": f"finding-{i}",
            "package": f"package-{i}",
            "package_version": "1.0",
            "fixed_version": "2.0",
        }
        for i in range(1001)
    ]
    scan_store.put(row)
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        reads = Mock(wraps=scan_store.list_all)
        monkeypatch.setattr(scan_store, "list_all", reads)
        graph_reads = Mock(wraps=finding_page_read._project_findings_reachability)
        monkeypatch.setattr(finding_page_read, "_project_findings_reachability", graph_reads)
        response = client.get("/v1/findings/remediation")
        assert response.status_code == 200
        assert response.json()["source_findings"] == 1001
        assert reads.call_count == (0 if isinstance(scan_store, SQLiteJobStore) else 1)
        assert graph_reads.call_count == 0
    scan_store.put(pushed(9, scope="v1:" + "a" * 64, empty=True))
    assert _plan()["source_findings"] == 0


def test_grouped_findings_and_facets_share_one_current_evidence_fold(scan_store, monkeypatch):  # noqa: F811
    from unittest.mock import Mock

    from agent_bom.api import findings_current

    scan_store.put(pushed(8, scope="v1:" + "a" * 64))
    folds = Mock(wraps=findings_current.current_scan_findings)
    monkeypatch.setattr("agent_bom.api.findings_current.current_scan_findings", folds)
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        response = client.get("/v1/findings?group_occurrences=true&include_facets=true")
    assert response.status_code == 200
    assert response.json()["findings"]
    assert folds.call_count == 1


def test_collect_shared_advisory_uses_bounded_asset_identity_lookups(monkeypatch):
    from unittest.mock import Mock

    from agent_bom.api import finding_collection
    from agent_bom.api.finding_collection import collect_scan_findings

    row = pushed(8, scope="v1:" + "a" * 64)
    template = row.result["findings"][0]
    count = 200
    row.result["findings"] = [
        {**template, "id": f"finding-{i}", "canonical_id": f"finding-{i}", "package": "shared-lib", "asset": {"stable_id": f"asset-{i}"}}
        for i in range(count)
    ]
    reads = Mock(wraps=finding_collection._row_asset_key)
    monkeypatch.setattr(finding_collection, "_row_asset_key", reads)
    findings = collect_scan_findings(row)
    assert len(findings) == count
    assert 0 < reads.call_count <= count * 8


def test_remediation_preserves_existing_taxonomy_tags_through_safe_projection():
    from agent_bom.api.remediation_view import current_remediation_response, remediation_finding_projection

    row = remediation_finding_projection(
        {
            "cve_id": "CVE-2023-4863",
            "package_name": "libwebp",
            "package_version": "1.2.0",
            "fixed_version": "1.3.2",
            "severity": "high",
            "owasp_tags": ["LLM02", "LLM03"],
            "atlas_tags": ["AML.T0010"],
            "framework_tags": ["owasp_llm:LLM02", "soc2:CC6.1"],
        }
    )
    plan = current_remediation_response({"findings": [row], "completeness": {"status": "complete"}}).remediation_plan[0]
    assert plan["owasp_tags"] == ["LLM02", "LLM03"]
    assert plan["atlas_tags"] == ["AML.T0010"]
    assert plan["soc2_tags"] == ["CC6.1"]


def test_remediation_taxonomy_does_not_restore_secrets_or_unknown_controls():
    from agent_bom.api.remediation_view import remediation_finding_projection

    row = remediation_finding_projection(
        {
            "framework_tags": ["owasp_llm:LLM02", "owasp_llm:NOT-A-CONTROL", "unknown:CC6.1", "soc2:token=private-value"],
            "owasp_tags": ["https://private.example/token?secret=value"],
        }
    )
    assert row["owasp_tags"] == ["LLM02"]
    assert "soc2_tags" not in row
    assert "private-value" not in str(row)
    assert "private.example" not in str(row)


def test_current_remediation_endpoint_retains_finding_taxonomy(scan_store):  # noqa: F811
    row = pushed(8, scope="v1:" + "a" * 64)
    row.result["findings"][0].update(
        package="libwebp",
        package_version="1.2.0",
        fixed_version="1.3.2",
        owasp_tags=["LLM02"],
        atlas_tags=["AML.T0010"],
        framework_tags=["soc2:CC6.1"],
    )
    scan_store.put(row)
    plan = _plan()["remediation_plan"][0]
    assert plan["owasp_tags"] == ["LLM02"]
    assert plan["atlas_tags"] == ["AML.T0010"]
    assert plan["soc2_tags"] == ["CC6.1"]


def test_remediation_reads_the_findings_default_window_and_says_so(scan_store):  # noqa: F811
    """Remediation's package count shares the findings page's read window."""
    from agent_bom.api import time_window

    scan_store.put(pushed(8, scope="v1:" + "a" * 64))
    body = _plan()
    expected = time_window.window_metadata(time_window.normalize_window_days(None))
    assert body["window"]["days"] == expected["days"]
    assert body["window"]["applied"] is True


def test_current_remediation_api_carries_held_on_server_credential_names(scan_store):  # noqa: F811
    row = pushed(8, scope="v1:" + "a" * 64)
    row.result["findings"][0].update(package="demo-lib", package_version="1.0.0", ecosystem="pypi", fixed_version="2.0.0")
    evidence = row.result["findings"][0].setdefault("evidence", {})
    evidence["server_credentials"] = ["DATABASE_URL", "STRIPE_KEY", "postgres://user:hunter2@db/prod"]
    scan_store.put(row)
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant="history-tenant"))
        body = client.get("/v1/findings/remediation").json()
    [item] = body["remediation_plan"]
    assert item["server_credentials"] == ["DATABASE_URL", "STRIPE_KEY"]
    assert item["server_credential_count"] == 2
    assert "hunter2" not in repr(body)
    assert _plan("another-tenant")["remediation_plan"] == []


def test_remediation_keeps_an_open_finding_past_the_default_window(scan_store):  # noqa: F811
    old, recent = pushed(6, scope="v1:" + "a" * 64), pushed(8, scope="v1:" + "b" * 64)
    for row, name in ((old, "old-lib"), (recent, "recent-lib")):
        row.result["findings"][0].update(package=name, package_version="1.0.0", fixed_version="2.0.0")
        scan_store.put(row)
    body = _plan()
    # A scan older than the window proves nothing was fixed: its finding stays open, and stale.
    assert sorted(row["package"] for row in body["remediation_plan"]) == ["old-lib", "recent-lib"]
    assert body["window"]["days"] == 90
    assert body["window"]["since"] == "2026-07-03T00:00:00+00:00"


def test_remediation_skips_unusable_rows_and_reuses_identical_projection_per_request(monkeypatch):
    from unittest.mock import Mock

    from agent_bom.api import remediation_view as view

    redact = Mock(wraps=view.safe_finding_response_payload)
    monkeypatch.setattr(view, "safe_finding_response_payload", redact)
    project = view.remediation_projector()
    assert project({"title": "posture"}) == {}
    row = {"package": "lib", "cve_id": "CVE-2024-12345", "severity": "high"}
    assert project(row) == project({**row, "unrelated": 1})
    assert redact.call_count == 1
    assert project({**row, "severity": "low"})["severity"] == "low"
    view.remediation_projector()(row)
    assert redact.call_count == 3


def test_remediation_cache_key_failure_still_sanitizes_each_row(monkeypatch):
    from unittest.mock import Mock

    from agent_bom.api import remediation_view as view

    row = {"package": "lib", "cve_id": "CVE-2024-12345", "severity": "high"}
    expected = view.remediation_finding_projection(row)
    encoder = Mock()
    encoder.dumps.side_effect = ValueError
    monkeypatch.setattr(view, "json", encoder)
    redact = Mock(wraps=view.safe_finding_response_payload)
    monkeypatch.setattr(view, "safe_finding_response_payload", redact)
    project = view.remediation_projector()
    assert project(row) == expected
    assert project(row) == expected
    assert redact.call_count == 2


@pytest.mark.parametrize(("route", "field"), [("remediation", "source_findings"), ("context-summary", "count")])
def test_projection_only_reads_do_not_load_inventory_for_metadata(scan_store, monkeypatch, route, field):  # noqa: F811
    from unittest.mock import Mock

    from agent_bom.api import finding_snapshot_read

    scan_store.put(pushed(8, scope="v1:" + "a" * 64))
    inventory = Mock(wraps=finding_snapshot_read._completed_jobs_for_tenant)
    monkeypatch.setattr(finding_snapshot_read, "_completed_jobs_for_tenant", inventory)
    with TestClient(app) as client:
        for tenant, expected in [("history-tenant", 1), ("another-tenant", 0)]:
            response = client.get(f"/v1/findings/{route}", headers=proxy_headers(role="analyst", tenant=tenant))
            assert response.status_code == 200
            assert response.json()[field] == expected
    inventory.assert_not_called()
