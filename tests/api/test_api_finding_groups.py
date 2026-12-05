"""Server-backed issue grouping preserves asset-scoped finding occurrences."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from agent_bom.api.models import JobStatus, ScanJob, ScanRequest
from agent_bom.api.server import app, set_job_store
from agent_bom.api.store import InMemoryJobStore
from agent_bom.api.stores import _get_store
from agent_bom.finding import Asset, Finding, FindingSource, FindingType
from tests.auth_helpers import disable_trusted_proxy_env, enable_trusted_proxy_env, proxy_headers


def setup_module() -> None:
    enable_trusted_proxy_env()


def teardown_module() -> None:
    disable_trusted_proxy_env()
    set_job_store(InMemoryJobStore())


def _finding(asset_identifier: str, *, severity: str = "high", cve_id: str = "CVE-2026-1000") -> dict[str, object]:
    return Finding(
        finding_type=FindingType.CVE,
        source=FindingSource.MCP_SCAN,
        asset=Asset(
            name="requests",
            asset_type="package",
            identifier=asset_identifier,
        ),
        severity=severity,
        cve_id=cve_id,
    ).to_dict()


def test_findings_group_view_preserves_and_expands_asset_occurrences() -> None:
    tenant = "finding-groups"
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id="scan-groups", tenant_id=tenant, created_at="2026-08-20T12:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    job.result = {
        "findings": [
            _finding("pkg:pypi/requests@2.0.0?image=api"),
            _finding("pkg:pypi/requests@2.0.0?image=worker"),
        ]
    }
    _get_store().put(job)
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)

    raw = client.get("/v1/findings?limit=10&window_days=0", headers=headers).json()
    grouped = client.get(
        "/v1/findings?group_occurrences=true&limit=10&window_days=0",
        headers=headers,
    ).json()

    assert raw["count"] == 2
    assert grouped["count"] == 1
    assert grouped["total"] == 1
    assert grouped["filters"]["group_occurrences"] is True
    row = grouped["findings"][0]
    assert row["occurrence_count"] == 2
    assert row["occurrences_truncated"] is False
    assert {item["finding_id"] for item in row["occurrences"]} == {
        raw["findings"][0]["finding_id"],
        raw["findings"][1]["finding_id"],
    }
    # Public responses intentionally omit raw asset identifiers, but the two
    # opaque asset identities remain distinct and joinable.
    assert len({item["asset"]["stable_id"] for item in row["occurrences"]}) == 2


def test_findings_group_view_paginates_groups_without_collapsing_advisories() -> None:
    tenant = "finding-group-pages"
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id="scan-group-pages", tenant_id=tenant, created_at="2026-08-20T12:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    rows = []
    for cve in ("CVE-2026-1000", "CVE-2026-2000"):
        finding = Finding(
            finding_type=FindingType.CVE,
            source=FindingSource.MCP_SCAN,
            asset=Asset(name="requests", asset_type="package", identifier=f"pkg:pypi/requests@2.0.0?cve={cve}"),
            severity="high",
            cve_id=cve,
        )
        rows.append(finding.to_dict())
    job.result = {"findings": rows}
    _get_store().put(job)
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)

    first = client.get(
        "/v1/findings?group_occurrences=true&limit=1&window_days=0",
        headers=headers,
    ).json()
    second = client.get(
        f"/v1/findings?group_occurrences=true&limit=1&window_days=0&cursor={first['next_cursor']}",
        headers=headers,
    ).json()

    assert first["total"] == 2
    assert first["has_more"] is True
    assert first["next_cursor"]
    assert second["has_more"] is False
    assert {first["findings"][0]["cve_id"], second["findings"][0]["cve_id"]} == {
        "CVE-2026-1000",
        "CVE-2026-2000",
    }


def test_findings_group_view_facets_count_issue_groups_not_occurrences() -> None:
    tenant = "finding-group-facets"
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id="scan-group-facets", tenant_id=tenant, created_at="2026-08-20T12:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    job.result = {
        "findings": [
            _finding("pkg:pypi/requests@2.0.0?image=api", severity="high"),
            _finding("pkg:pypi/requests@2.0.0?image=worker", severity="high"),
            {
                **_finding("pkg:pypi/requests@2.0.0?image=batch", severity="critical"),
                "cve_id": "CVE-2026-2000",
            },
        ]
    }
    _get_store().put(job)
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)

    grouped = client.get(
        "/v1/findings?group_occurrences=true&include_facets=true&limit=10&window_days=0",
        headers=headers,
    ).json()
    critical = client.get(
        "/v1/findings?group_occurrences=true&include_facets=true&severity=critical&limit=10&window_days=0",
        headers=headers,
    ).json()

    assert grouped["total"] == 2
    assert grouped["facets"]["severity"] == {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 0,
        "unknown": 0,
    }
    # Severity facets are self-excluding so changing the active band does not
    # make the other issue counts disappear.
    assert critical["total"] == 1
    assert critical["facets"]["severity"] == grouped["facets"]["severity"]


def test_findings_group_view_with_facets_answers_under_a_reachability_filter() -> None:
    """The Findings page sends grouping, facets and a reachability filter together.

    The reachability view walks the store without facets, so the grouped
    envelope must label its group-derived severity histogram without assuming a
    first-page facet block exists.
    """
    tenant = "finding-group-facets-reachability"
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id="scan-group-facets-reach", tenant_id=tenant, created_at="2026-08-20T12:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    job.result = {
        "findings": [
            _finding("pkg:pypi/requests@2.0.0?image=api", severity="high"),
            {**_finding("pkg:pypi/requests@2.0.0?image=batch", severity="critical"), "cve_id": "CVE-2026-2000"},
        ]
    }
    _get_store().put(job)
    response = TestClient(app).get(
        "/v1/findings?group_occurrences=true&include_facets=true&reachability=unassessed&limit=10&window_days=0",
        headers=proxy_headers(role="analyst", tenant=tenant),
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == 2
    assert body["facets"]["severity"]["critical"] == 1
    assert body["facets"]["severity"]["high"] == 1
    assert body["facet_metadata"]["severity_basis"] == "canonical issue groups"


def test_grouping_projects_graph_reachability_once_after_the_occurrence_walk(monkeypatch) -> None:
    """Internal grouping pages must not re-join the same persisted graph.

    The landing query walks occurrences in 1,000-row chunks. Reachability is a
    property of the returned issue rows, so projecting each internal chunk made
    graph latency multiply with occurrence count and turned Findings into the
    slowest primary screen.
    """
    tenant = "finding-group-reachability-once"
    set_job_store(InMemoryJobStore())
    job = ScanJob(
        job_id="scan-group-reachability-once",
        tenant_id=tenant,
        created_at="2026-08-20T12:00:00Z",
        request=ScanRequest(),
    )
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    job.result = {"findings": [_finding(f"pkg:pypi/requests@2.0.0?image=worker-{index}") for index in range(1_005)]}
    _get_store().put(job)
    calls: list[int] = []
    sanitizations: list[str] = []

    def project_once(rows, **_kwargs):
        calls.append(len(rows))
        return SimpleNamespace(rows=rows, truncated=False)

    monkeypatch.setattr(
        "agent_bom.api.finding_page_read.project_persisted_graph_reachability",
        project_once,
    )
    from agent_bom import finding_scope

    real_sanitizer = finding_scope.safe_finding_response_payload

    def count_sanitization(row):
        sanitizations.append(str(row.get("id") or row.get("finding_id") or ""))
        return real_sanitizer(row)

    monkeypatch.setattr(finding_scope, "safe_finding_response_payload", count_sanitization)
    response = TestClient(app).get(
        "/v1/findings?group_occurrences=true&include_facets=true&limit=25&window_days=0",
        headers=proxy_headers(role="analyst", tenant=tenant),
    )

    assert response.status_code == 200, response.text
    assert response.json()["count"] == 1
    assert calls == [1]
    # One representative plus the bounded occurrence sample crosses the public
    # boundary. The other 979 rows are grouped/faceted without public projection.
    assert len(sanitizations) == 26


def _put_group_fixture(tenant: str, job_id: str) -> None:
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    job = ScanJob(job_id=job_id, tenant_id=tenant, created_at=stamp, request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = stamp
    job.result = {
        "findings": [
            _finding("pkg:pypi/requests@2.0.0?image=api", severity="critical"),
            _finding("pkg:pypi/requests@2.0.0?image=worker", severity="critical"),
            _finding("pkg:pypi/requests@2.0.0?image=batch", severity="critical"),
            _finding("pkg:pypi/requests@2.0.0?image=api", severity="high", cve_id="CVE-2026-3000"),
            _finding("pkg:pypi/requests@2.0.0?image=worker", severity="high", cve_id="CVE-2026-3000"),
        ]
    }
    _get_store().put(job)


def test_nav_issue_counts_equal_findings_page_default_query() -> None:
    from agent_bom.api.compliance_hub_store import get_compliance_hub_store

    tenant = "finding-group-nav-contract"
    set_job_store(InMemoryJobStore())
    get_compliance_hub_store().clear(tenant)
    _put_group_fixture(tenant, "scan-nav-contract")
    _put_group_fixture("finding-group-nav-other", "scan-nav-other")
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)

    page = client.get(
        "/v1/findings?group_occurrences=true&include_facets=true&approximate_total=true&limit=50&window_days=90",
        headers=headers,
    ).json()
    counts = client.get("/v1/posture/counts", headers=headers).json()

    assert page["total"] == 2
    assert page["facets"]["severity"]["critical"] == 1
    assert page["facets"]["severity"]["high"] == 1
    for surface in (counts["issues"],):
        assert surface["basis"] == "issue_groups"
        assert surface["approximate"] is False
        assert surface["total"] == page["total"]
        assert surface["critical"] == page["facets"]["severity"]["critical"]
        assert surface["high"] == page["facets"]["severity"]["high"]
        assert surface["medium"] == surface["low"] == surface["unrated"] == 0
    # Occurrence totals remain available and reconcile with the raw drill.
    raw = client.get("/v1/findings?limit=50&window_days=90", headers=headers).json()
    assert counts["total"] == raw["total"] == 5
    assert counts["critical"] == 3


def test_nav_issue_counts_refresh_immediately_when_a_new_scan_lands() -> None:
    from agent_bom.api.compliance_hub_store import get_compliance_hub_store

    tenant = "finding-group-nav-refresh"
    set_job_store(InMemoryJobStore())
    get_compliance_hub_store().clear(tenant)
    _put_group_fixture(tenant, "scan-nav-refresh-1")
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)
    assert client.get("/v1/posture/counts", headers=headers).json()["issues"]["total"] == 2

    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    job = ScanJob(job_id="scan-nav-refresh-2", tenant_id=tenant, created_at=stamp, request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = stamp
    job.result = {"findings": [_finding("pkg:pypi/requests@2.0.0?image=api", severity="medium", cve_id="CVE-2026-4000")]}
    _get_store().put(job)

    page = client.get("/v1/findings?group_occurrences=true&include_facets=true&limit=50&window_days=90", headers=headers).json()
    issues = client.get("/v1/posture/counts", headers=headers).json()["issues"]
    assert issues["total"] == page["total"]
    assert issues["medium"] == page["facets"]["severity"]["medium"]


def test_nav_issue_counts_reuse_one_grouped_walk_while_evidence_is_unchanged(monkeypatch) -> None:
    from agent_bom.api import finding_snapshot_read as scan_routes
    from agent_bom.api.compliance_hub_store import get_compliance_hub_store

    tenant = "finding-group-nav-cache"
    set_job_store(InMemoryJobStore())
    get_compliance_hub_store().clear(tenant)
    _put_group_fixture(tenant, "scan-nav-cache")
    walks: list[str] = []
    real = scan_routes._list_finding_groups_impl

    def counting(*args, **kwargs):
        walks.append("walk")
        return real(*args, **kwargs)

    monkeypatch.setattr(scan_routes, "_list_finding_groups_impl", counting)
    client = TestClient(app)
    first = client.get("/v1/posture/counts", headers=proxy_headers(role="analyst", tenant=tenant)).json()
    second = client.get("/v1/posture/counts", headers=proxy_headers(role="analyst", tenant=tenant)).json()
    other = client.get("/v1/posture/counts", headers=proxy_headers(role="analyst", tenant="finding-group-nav-empty")).json()

    assert {k: v for k, v in first["issues"].items() if k != "window"} == {k: v for k, v in second["issues"].items() if k != "window"}
    assert other["issues"]["total"] == 0
    assert len(walks) == 2


def test_groups_keep_ecosystems_and_reconcile_occurrence_drilldown() -> None:
    tenant = "finding-group-ecosystems"
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id="scan-ecosystems", tenant_id=tenant, created_at="2026-10-16T00:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-10-16T00:01:00Z"
    job.result = {
        "findings": [
            _finding("pkg:pypi/requests@2.0?image=one"),
            _finding("pkg:pypi/requests@2.0?image=two"),
            _finding("pkg:npm/requests@2.0?image=three"),
        ]
    }
    _get_store().put(job)
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)
    raw = client.get("/v1/findings?limit=10&window_days=0", headers=headers).json()
    grouped = client.get("/v1/findings?group_occurrences=true&include_facets=true&limit=10&window_days=0", headers=headers).json()
    assert grouped["total"] == 2
    assert sorted(row["occurrence_count"] for row in grouped["findings"]) == [1, 2]
    assert sum(row["occurrence_count"] for row in grouped["findings"]) == raw["total"] == 3
    assert {item["finding_id"] for row in grouped["findings"] for item in row["occurrences"]} == {
        row["finding_id"] for row in raw["findings"]
    }
    assert grouped["facets"]["severity"]["high"] == 2
    assert (
        client.get("/v1/findings?group_occurrences=true&window_days=0", headers=proxy_headers(role="analyst", tenant="other")).json()[
            "total"
        ]
        == 0
    )


def test_group_identity_normalizes_known_ecosystem_aliases_and_pypi_names() -> None:
    from agent_bom.api.finding_grouping import _finding_group_identity

    common = {"vulnerability_id": "CVE-2026-1000"}
    assert _finding_group_identity({**common, "package_name": "Example_Pkg", "ecosystem": "PyPI"}) == _finding_group_identity(
        {**common, "package_name": "example-pkg", "ecosystem": "pypi"}
    )
    assert _finding_group_identity({**common, "package_name": "example.org/mod", "ecosystem": "golang"}) == _finding_group_identity(
        {**common, "package_name": "example.org/mod", "ecosystem": "go"}
    )


def test_group_identity_does_not_coalesce_distinct_purl_only_packages() -> None:
    from agent_bom.api.finding_grouping import _finding_group_identity

    common = {"vulnerability_id": "CVE-2026-1000"}
    assert _finding_group_identity({**common, "asset": {"identifier": "pkg:pypi/one@1"}}) != _finding_group_identity(
        {**common, "asset": {"identifier": "pkg:pypi/two@1"}}
    )


@pytest.mark.parametrize("budget", [2, 50_000])
def test_issue_counts_preserve_groups_without_unused_facets_or_path_projection(monkeypatch, budget) -> None:
    """A count read uses canonical groups without computing discarded page detail."""
    from starlette.requests import Request

    from agent_bom.api import finding_grouping, finding_page_read, finding_snapshot_read
    from agent_bom.api.compliance_hub_store import get_compliance_hub_store

    tenant = "finding-group-count-only"
    set_job_store(InMemoryJobStore())
    get_compliance_hub_store().clear(tenant)
    _put_group_fixture(tenant, "scan-count-only")
    request = Request({"type": "http", "method": "GET", "path": "/v1/posture/counts", "headers": [], "state": {}})
    request.state.tenant_id = tenant
    monkeypatch.setattr(finding_grouping, "_FINDING_GROUP_MAX_OCCURRENCES", budget)
    real_groups = finding_snapshot_read._list_finding_groups_impl
    with monkeypatch.context() as original_path:

        def detailed_groups(*args, **kwargs):
            return real_groups(*args, **{**kwargs, "summary_only": False})

        original_path.setattr(finding_snapshot_read, "_list_finding_groups_impl", detailed_groups)
        expected = finding_snapshot_read.issue_severity_counts(request)
    assert expected["approximate"] is (budget == 2)
    if budget == 50_000:
        assert expected["total"] == 2
        assert expected["critical"] == expected["high"] == 1

    def unused_detail(*args, **kwargs):
        raise AssertionError("count-only read must not build occurrence facets or graph page details")

    monkeypatch.setattr(finding_page_read, "_finding_facets_bounded", unused_detail)
    monkeypatch.setattr(finding_page_read, "_project_findings_reachability", unused_detail)
    actual = finding_snapshot_read.issue_severity_counts(request)
    assert {k: v for k, v in actual.items() if k != "window"} == {k: v for k, v in expected.items() if k != "window"}


def _credential(server: str) -> dict[str, object]:
    return {
        **Finding(
            finding_type=FindingType.CREDENTIAL_EXPOSURE,
            source=FindingSource.MCP_SCAN,
            asset=Asset(name="env", asset_type="mcp_server", identifier=f"server:{server}"),
            severity="high",
            title="Exposed API key",
        ).to_dict(),
        "evidence": {"graph_reachable": True},
    }


def _signal_job(tenant: str) -> None:
    set_job_store(InMemoryJobStore())
    job = ScanJob(job_id=f"scan-{tenant}", tenant_id=tenant, created_at="2026-08-20T12:00:00Z", request=ScanRequest())
    job.status = JobStatus.DONE
    job.completed_at = "2026-08-20T12:01:00Z"
    job.result = {
        "findings": [
            # One KEV issue with three occurrences; only the last is reachable and carries EPSS.
            {**_finding("pkg:pypi/requests@2.0.0?image=api"), "is_kev": True},
            {**_finding("pkg:pypi/requests@2.0.0?image=worker"), "is_kev": True},
            {**_finding("pkg:pypi/requests@2.0.0?image=batch"), "is_kev": True, "epss_score": 0.4, "evidence": {"graph_reachable": True}},
            # A second, unreachable issue in the same lane.
            {
                **_finding("pkg:pypi/requests@2.0.0?image=api", severity="critical", cve_id="CVE-2026-2000"),
                "evidence": {"graph_reachable": False},
            },
            # Two reachable credential issues in the secrets lane, one per server.
            _credential("a"),
            _credential("b"),
        ]
    }
    _get_store().put(job)


def _partition_total(buckets: dict[str, int]) -> int:
    return sum(int(value) for value in buckets.values())


def test_grouped_signal_facets_count_issues_in_the_lane_and_reconcile_with_severity() -> None:
    tenant = "finding-group-signal-facets"
    _signal_job(tenant)
    client = TestClient(app)
    headers = proxy_headers(role="analyst", tenant=tenant)
    query = "/v1/findings?group_occurrences=true&include_facets=true&limit=10&window_days=0"

    vulns = client.get(f"{query}&lane=vulnerabilities", headers=headers).json()
    facets = vulns["facets"]
    assert vulns["total"] == 2
    assert _partition_total(facets["severity"]) == 2
    # Issue units, lane-scoped: the reachable KEV issue counts once, not per occurrence,
    # and the reachable credential issue in the secrets lane is excluded.
    assert facets["reachability"] == {"reachable": 1, "unreachable": 1, "unassessed": 0}
    assert facets["exploit_intelligence"] == {"kev_and_epss": 1, "kev_only": 0, "epss_only": 0, "unavailable": 1}
    assert vulns["facet_metadata"]["signal_basis"] == "canonical issue groups"

    secrets = client.get(f"{query}&lane=secrets", headers=headers).json()["facets"]
    assert _partition_total(secrets["severity"]) == _partition_total(secrets["reachability"]) == 2
    assert secrets["reachability"]["reachable"] == 2

    everything = client.get(query, headers=headers).json()["facets"]
    assert _partition_total(everything["reachability"]) == _partition_total(everything["severity"]) == 4

    # Under a severity filter the signals partition the selected band (the histogram excludes its own filter).
    critical = client.get(f"{query}&lane=vulnerabilities&severity=critical", headers=headers).json()["facets"]
    assert _partition_total(critical["reachability"]) == critical["severity"]["critical"] == 1
    assert critical["reachability"]["unreachable"] == 1


def test_grouped_signal_facets_stay_tenant_scoped() -> None:
    _signal_job("finding-group-signal-owner")
    other = (
        TestClient(app)
        .get(
            "/v1/findings?group_occurrences=true&include_facets=true&limit=10&window_days=0",
            headers=proxy_headers(role="analyst", tenant="finding-group-signal-other"),
        )
        .json()
    )
    assert other["total"] == 0
    assert _partition_total(other.get("facets", {}).get("reachability", {})) == 0
