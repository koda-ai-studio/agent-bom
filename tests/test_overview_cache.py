"""Per-tenant overview cache (pre-release scale hardening, #3963 follow-up).

``_build_overview`` folds every finding of every completed scan. These tests pin
the TTL + fingerprint cache: a re-read with unchanged job metadata skips the
fold, new scan data invalidates it, and the numbers never change.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from starlette.requests import Request

from agent_bom.api.routes import overview


class _FakeStore:
    def __init__(self, jobs):
        self._jobs = jobs

    def list_all(self, tenant_id):
        return list(self._jobs)


def _job(
    job_id: str,
    status: str = "done",
    completed_at: str = "2026-07-15T00:00:00Z",
    *,
    generated_at: str = "2026-07-15T00:00:00Z",
):
    return SimpleNamespace(
        job_id=job_id,
        tenant_id="acme",
        status=status,
        completed_at=completed_at,
        result={"scan_id": job_id, "generated_at": generated_at, "schema_version": "scan-report.v1"},
    )


@pytest.fixture(autouse=True)
def _clean_cache(monkeypatch):
    overview._reset_overview_cache()
    monkeypatch.setattr(overview, "_tenant_id", lambda request: "acme")
    monkeypatch.delenv("AGENT_BOM_OVERVIEW_CACHE_TTL_SECONDS", raising=False)
    yield
    overview._reset_overview_cache()


def _install(monkeypatch, jobs, hub_severity=None):
    store = _FakeStore(jobs)
    monkeypatch.setattr(overview, "_get_store", lambda: store)
    hub_state = dict(hub_severity or {"critical": 0, "high": 0})
    monkeypatch.setattr(overview, "_hub_severity_snapshot", lambda request, **kwargs: dict(hub_state))
    calls = {"n": 0}

    def _fake_compose(
        request,
        tenant_id,
        jobs_arg,
        hub_severity,
        hub_failing_frameworks,
        hub_evidence_revision=None,
        **kwargs,
    ):
        calls["n"] += 1
        return {"schema_version": "overview.v1", "tenant_id": tenant_id, "job_count": len(jobs_arg)}

    monkeypatch.setattr(overview, "_compose_overview", _fake_compose)
    return calls


def test_hub_ingest_invalidates_cache(monkeypatch):
    jobs = [_job("j1")]
    hub = {"critical": 0, "high": 0}
    store = _FakeStore(jobs)
    monkeypatch.setattr(overview, "_get_store", lambda: store)
    monkeypatch.setattr(overview, "_hub_severity_snapshot", lambda request, **kwargs: dict(hub))
    calls = {"n": 0}

    def _fake_compose(
        request,
        tenant_id,
        jobs_arg,
        hub_severity,
        hub_failing_frameworks,
        hub_evidence_revision=None,
        **kwargs,
    ):
        calls["n"] += 1
        return {"hub_critical": hub_severity.get("critical", 0)}

    monkeypatch.setattr(overview, "_compose_overview", _fake_compose)
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    overview._build_overview(req)
    assert calls["n"] == 1

    # Bulk-ingested findings change hub current-state (not any scan job) — the
    # cache must still invalidate so the headline reflects them.
    hub["critical"] = 3
    result = overview._build_overview(req)
    assert calls["n"] == 2
    assert result["hub_critical"] == 3


def test_second_read_within_ttl_skips_fold(monkeypatch):
    calls = _install(monkeypatch, [_job("j1")])
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    first = overview._build_overview(req)
    second = overview._build_overview(req)

    assert calls["n"] == 1  # folded once, second served from cache
    assert first == second


def test_new_scan_invalidates_cache(monkeypatch):
    jobs = [_job("j1")]
    calls = _install(monkeypatch, jobs)
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    overview._build_overview(req)
    assert calls["n"] == 1

    # A new completed scan lands -> fingerprint changes -> refold.
    jobs.append(_job("j2"))
    result = overview._build_overview(req)

    assert calls["n"] == 2
    assert result["job_count"] == 2


def test_status_transition_invalidates_cache(monkeypatch):
    job = _job("j1", status="running", completed_at="")
    calls = _install(monkeypatch, [job])
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    overview._build_overview(req)
    assert calls["n"] == 1

    # Same job id, but it completes -> fingerprint must change.
    job.status = "done"
    job.completed_at = "2026-07-15T01:00:00Z"
    overview._build_overview(req)
    assert calls["n"] == 2


def test_same_job_metadata_with_new_canonical_evidence_invalidates_cache(monkeypatch):
    job = _job("j1")
    calls = _install(monkeypatch, [job])
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    overview._build_overview(req)
    assert calls["n"] == 1

    # A stored result can be refreshed in place while job id/status/completion
    # and the severity shape remain identical. Its canonical generated_at is
    # the evidence version and must invalidate KEV/top-risk/compliance output.
    job.result["generated_at"] = "2026-07-15T00:05:00Z"
    overview._build_overview(req)
    assert calls["n"] == 2


def test_ttl_zero_disables_cache(monkeypatch):
    monkeypatch.setenv("AGENT_BOM_OVERVIEW_CACHE_TTL_SECONDS", "0")
    calls = _install(monkeypatch, [_job("j1")])
    req = Request({"type": "http", "state": {"tenant_id": "acme"}})

    overview._build_overview(req)
    overview._build_overview(req)

    assert calls["n"] == 2  # caching disabled -> always refolds


def test_scan_aggregate_key_changes_when_suppressions_change(monkeypatch) -> None:
    """Exceptions change counts without a scan write, so the versioned aggregate key must follow them."""
    from agent_bom.api import overview_cache

    class VersionedStore:
        def done_job_versions(self, tenant_id):
            return [("job-1", "7")]

    revision = {"value": "before"}
    monkeypatch.setattr(overview_cache, "suppression_revision", lambda tenant_id: revision["value"], raising=False)
    store = VersionedStore()
    before = overview_cache.scan_aggregate_key(store, "tenant-a", "fallback", 3)
    assert overview_cache.scan_aggregate_key(store, "tenant-a", "fallback", 3) == before
    revision["value"] = "after"
    assert overview_cache.scan_aggregate_key(store, "tenant-a", "fallback", 3) != before
