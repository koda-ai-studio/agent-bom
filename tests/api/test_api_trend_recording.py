from __future__ import annotations

import pytest

from agent_bom.api.trend_recording import record_scan_trend_best_effort, trend_point_from_scan_result
from agent_bom.baseline import InMemoryTrendStore


def test_trend_point_uses_canonical_scan_result_and_vulnerability_counts() -> None:
    point = trend_point_from_scan_result(
        {
            "scan_id": "scan-123",
            "generated_at": "2026-08-20T12:00:00Z",
            "posture_scorecard": {"grade": "C", "score": 72.5, "no_data": False},
            "packages": [
                {
                    "name": "alpha",
                    "version": "1.0.0",
                    "vulnerabilities": [
                        {"id": "CVE-1", "severity": "critical"},
                        {"id": "CVE-2", "severity": "high"},
                    ],
                },
                {
                    "name": "beta",
                    "version": "2.0.0",
                    "vulnerabilities": [
                        {"id": "CVE-3", "severity": "medium"},
                        {"id": "CVE-4", "severity": "low"},
                    ],
                },
            ],
        },
        tenant_id="tenant-a",
    )

    assert point is not None
    assert point.idempotency_key == "tenant-a:scan-123"
    assert point.total_vulns == 4
    assert (point.critical, point.high, point.medium, point.low) == (1, 1, 1, 1)
    assert point.posture_score == 72.5


def test_trend_point_rejects_ungraded_or_identity_free_results() -> None:
    assert (
        trend_point_from_scan_result(
            {"scan_id": "scan-123", "posture_scorecard": {"grade": "N/A", "score": 0, "no_data": True}},
            tenant_id="tenant-a",
        )
        is None
    )
    assert (
        trend_point_from_scan_result(
            {"posture_scorecard": {"grade": "A", "score": 95, "no_data": False}},
            tenant_id="tenant-a",
        )
        is None
    )


@pytest.fixture
def trend_store(monkeypatch):
    store = InMemoryTrendStore()
    monkeypatch.setattr("agent_bom.api.stores._get_trend_store", lambda: store)
    monkeypatch.setattr("agent_bom.api.stores._get_store", lambda: pytest.fail("second scan read can cross revisions"))
    return store


def _graded_scan():
    return {"scan_id": "same-id", "generated_at": "2026-08-20T12:00:00Z", "posture_scorecard": {"grade": "C", "score": 72}}


def test_headline_and_issue_groups_share_one_tenant_read(monkeypatch, trend_store):
    tenants = {"one": ("B", 83, 2), "two": ("A", 96, 0)}
    reads = []

    def overview(request):
        tenant = request.state.tenant_id
        reads.append(tenant)
        grade, score, total = tenants[tenant]
        return {
            "posture": {"grade": grade, "score": score},
            "issue_counts": {"basis": "issue_groups", "total": total, "internal": "private"},
        }

    monkeypatch.setattr("agent_bom.api.routes.overview._build_overview", overview)
    for tenant, (grade, score, total) in tenants.items():
        assert record_scan_trend_best_effort(_graded_scan(), tenant_id=tenant, headline_posture=True)
        (point,) = trend_store.get_history(tenant_id=tenant)
        assert (point.posture_grade, point.posture_score) == (grade, score)
        counts = point.comparison_metadata["issue_counts"]
        assert counts["total"] == total and "internal" not in counts
    assert reads == list(tenants)


def test_ungradable_scan_never_fetches_headline(monkeypatch, trend_store):
    monkeypatch.setattr("agent_bom.api.routes.overview._build_overview", lambda _: pytest.fail("ungradable scan"))
    assert not record_scan_trend_best_effort({}, tenant_id="one", headline_posture=True)
    assert trend_store.get_history(tenant_id="one") == []


@pytest.mark.parametrize("case", ["unavailable", "occurrences", "missing"])
def test_unmeasured_issue_groups_never_inherit_another_revision(monkeypatch, trend_store, case, caplog):
    def overview(_):
        if case == "unavailable":
            raise RuntimeError("private diagnostic")
        counts = {"basis": "occurrences", "total": 90} if case == "occurrences" else None
        return {"posture": {"grade": "A", "score": 95}, "issue_counts": counts}

    monkeypatch.setattr("agent_bom.api.routes.overview._build_overview", overview)
    assert record_scan_trend_best_effort(_graded_scan(), tenant_id="one", headline_posture=True)
    (point,) = trend_store.get_history(tenant_id="one")
    assert point.posture_grade == ("C" if case == "unavailable" else "A")
    assert "issue_counts" not in point.comparison_metadata
    assert "private diagnostic" not in caplog.text
