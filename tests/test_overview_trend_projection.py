"""Trend recording must agree with the full dashboard without rendering it per push."""

from __future__ import annotations

import pytest
from starlette.requests import Request

from agent_bom.api import exec_posture, stores
from agent_bom.api.models import JobStatus, ScanJob, ScanRequest
from agent_bom.api.routes import overview
from agent_bom.api.store import SQLiteJobStore
from tests._clock_helpers import recent


@pytest.fixture
def estate(tmp_path):
    store = SQLiteJobStore(str(tmp_path / "jobs.db"))
    previous = stores._get_store()
    stores.set_job_store(store)
    overview._reset_overview_cache()
    yield store
    stores.set_job_store(previous)
    overview._reset_overview_cache()


def _scan(tenant, severity):
    stamp = recent("2026-08-31T11:00:00Z")
    return ScanJob(
        job_id="shared",
        tenant_id=tenant,
        created_at=stamp,
        completed_at=stamp,
        status=JobStatus.DONE,
        request=ScanRequest(),
        result={
            "findings": [{"id": "occurrence", "severity": severity, "source": "sca", "is_kev": True, "exposed_credentials": ["name"]}],
            "posture_scorecard": {"score": 74, "grade": "C"},
            "agents": [{"mcp_servers": [{"packages": [{"name": "example", "version": "1"}]}]}],
        },
    )


def _full(tenant):
    request = Request({"type": "http", "method": "GET", "path": "/v1/overview", "headers": [], "query_string": b"", "state": {}})
    request.state.tenant_id = tenant
    payload = overview._build_overview(request)
    assert payload["domains"]["ops"]["detail"]["packages"] == 1
    return {k: payload["posture"][k] for k in ("grade", "score")}, payload["issue_counts"]


def test_trend_skips_dashboard_work_and_never_caches_a_partial_response(estate, monkeypatch):
    for tenant, severity in [("one", "high"), ("two", "medium")]:
        estate.put(_scan(tenant, severity))
        with monkeypatch.context() as patch:
            for name in ("_job_package_ids", "_runtime_snapshot", "_cost_snapshot", "_identity_snapshot", "_current_coverage"):
                patch.setattr(overview, name, lambda *a, **kw: pytest.fail("trend built unrelated dashboard sections"))
            trend = exec_posture.tenant_trend_snapshot(tenant)
        assert trend[1][severity] == 1
        assert _full(tenant) == trend


def test_trend_retries_same_id_replacement_and_matches_cold_counts(estate, monkeypatch):
    job = _scan("one", "high")
    estate.put(job)
    other = SQLiteJobStore(estate._db_path)
    original = overview._exec_posture
    calls = []

    def compose(*args, **kwargs):
        grade = original(*args, **kwargs)
        calls.append(grade)
        if len(calls) == 1:
            job.result["findings"][0]["severity"] = "low"
            other.put(job)
        return grade

    monkeypatch.setattr(overview, "_exec_posture", compose)
    trend = exec_posture.tenant_trend_snapshot("one")
    assert len(calls) == 2
    assert trend[1]["low"] == 1
    overview._reset_overview_cache()
    assert trend == _full("one")


def test_pending_admission_does_not_force_trend_to_rebuild_complete_evidence(estate, monkeypatch):
    estate.put(_scan("one", "medium"))
    other = SQLiteJobStore(estate._db_path)
    original = overview._exec_posture
    calls = []

    def busy(*args, **kwargs):
        calls.append(True)
        pending = _scan("one", "critical")
        pending.job_id = f"pending-{len(calls)}"
        pending.status = JobStatus.PENDING
        other.put(pending)
        return original(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(overview, "_exec_posture", busy)
        trend = exec_posture.tenant_trend_snapshot("one")
    assert len(calls) == 1
    assert trend[1]["medium"] == 1
    assert trend[1]["critical"] == 0
    assert _full("one") == trend


def test_trend_does_not_decode_pending_reports_or_unpack_the_same_digest_twice(estate, monkeypatch):
    from agent_bom.api import finding_digest_persist, finding_fold_jobs

    assert finding_digest_persist.store_job_with_digest(estate, _scan("one", "high"))
    pending = _scan("one", "critical")
    pending.status = JobStatus.PENDING
    pending.job_id = "uncommitted"
    estate.put(pending)
    original = finding_fold_jobs._unpack
    unpacked = []
    decoded = []
    deserialize = estate._deserialize

    def decode(payload):
        job = deserialize(payload)
        decoded.append(job.job_id)
        return job

    def unpack(payload):
        unpacked.append(len(payload))
        return original(payload)

    monkeypatch.setattr(estate, "_deserialize", decode)
    monkeypatch.setattr(finding_fold_jobs, "_unpack", unpack)
    trend = exec_posture.tenant_trend_snapshot("one")
    assert trend[1]["high"] == 1
    assert (decoded.count("uncommitted"), len(unpacked)) == (0, 1)


def test_committed_trend_reads_no_historical_report_after_restart(estate, monkeypatch):
    from agent_bom.api import finding_digest_persist, finding_fold_jobs

    for tenant, severity in (("one", "high"), ("two", "medium")):
        for index in range(4):
            job = _scan(tenant, severity)
            job.job_id = str(index)
            job.result["scan_scope"] = f"project-{index}"
            job.result["packages"] = [{"name": "inventory-only"}] * 200
            assert finding_digest_persist.store_job_with_digest(estate, job)
    expected = {tenant: _full(tenant) for tenant in ("one", "two")}
    finding_fold_jobs.clear()
    overview._reset_overview_cache()
    restart = SQLiteJobStore(estate._db_path)
    stores.set_job_store(restart)
    with monkeypatch.context() as patch:
        for name in ("list_all", "jobs_with_versions"):
            patch.setattr(restart, name, lambda *a, **kw: pytest.fail("decoded history for scoring"))
        for tenant in expected:
            assert exec_posture.tenant_trend_snapshot(tenant) == expected[tenant]


def test_trend_uses_full_report_for_legacy_or_replaced_digest(estate, monkeypatch):
    from agent_bom.api import finding_digest_persist, overview_projection

    assert finding_digest_persist.store_job_with_digest(estate, _scan("one", "high"))
    other = SQLiteJobStore(estate._db_path)
    other.put(_scan("one", "low"))
    stable = _scan("one", "low")
    stable.job_id = "stable"
    assert finding_digest_persist.store_job_with_digest(estate, stable)
    loaded = []
    original = estate.jobs_with_versions

    def track(tenant, ids):
        loaded.extend(ids)
        return original(tenant, ids)

    monkeypatch.setattr(estate, "jobs_with_versions", track)
    jobs = overview_projection._trend_jobs(estate, "one")
    assert loaded == ["shared"]
    assert len(jobs) == 2
    assert all(job.result["findings"][0]["severity"] == "low" for job in jobs)


def test_trend_delete_large_legacy_and_damaged_metadata(estate):
    from agent_bom.api import finding_digest_persist, overview_projection

    other = SQLiteJobStore(estate._db_path)
    for key in ("large", "legacy", "invalid", "deleted"):
        job = _scan("one", "high")
        job.job_id = key
        if key == "large":
            job.result["coverage_warnings"] = ["x" * 102400]
        assert finding_digest_persist.store_job_with_digest(estate, job)
    assert other.delete("deleted", tenant_id="one")
    with other._conn as db:
        db.execute("UPDATE scan_finding_digests SET slim_job = ? WHERE job_id='invalid'", ("{}",))
        db.execute("DELETE FROM scan_finding_digests WHERE job_id='legacy'")
    jobs = overview_projection._trend_jobs(estate, "one")
    assert {job.job_id for job in jobs} == {"legacy", "large", "invalid"}
    assert all(job.result["agents"] for job in jobs)
    assert exec_posture.tenant_trend_snapshot("one") == _full("one")
