"""The ingest stores each scan's findings digest; readers load it instead of decoding the report."""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone

import pytest

from agent_bom.api import finding_fold_jobs, finding_walk_cache
from agent_bom.api.finding_digest_persist import persist_finding_digest, store_job_with_digest
from agent_bom.api.models import JobStatus, PushPayload, ScanJob, ScanRequest
from agent_bom.api.scan_finding_read import _fold_current_rows
from agent_bom.api.storage import finding_digests
from scripts.generate_graph_benchmark_estate import generate_estate
from tests.api.test_scan_job_sla_history import job

TENANT = "history-tenant"


@pytest.fixture
def sqlite_store(tmp_path, monkeypatch):
    from agent_bom.api import stores
    from agent_bom.api.compliance_hub_store import InMemoryComplianceHubStore, set_compliance_hub_store
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.setattr("agent_bom.api.campaign_reconciliation.poll_campaign_reconciliation", lambda: None)
    monkeypatch.setattr(finding_fold_jobs, "_fallback_logged", threading.Event())
    original = stores._store
    store = SQLiteJobStore(str(tmp_path / "jobs.db"))
    stores.set_job_store(store)
    set_compliance_hub_store(InMemoryComplianceHubStore())
    _fresh_process()
    yield store
    stores.set_job_store(original)
    set_compliance_hub_store(None)
    _fresh_process()


def _fresh_process() -> None:
    """What a reader that never built a digest itself holds: nothing."""
    finding_fold_jobs.clear()
    finding_walk_cache.clear()


def _estate_job(agents: int, *, tenant: str = TENANT, job_id: str = "estate-1") -> ScanJob:
    from agent_bom.api.push_evidence import normalize_pushed_report

    report, _ = generate_estate(agents=agents, seed=7, vulnerable_package_rate=0.08)
    result = normalize_pushed_report(PushPayload.model_validate({**report, "source_id": "q"}), fallback_scan_id=job_id)
    result["pushed"] = True
    now = datetime(2026, 11, 1, tzinfo=timezone.utc).isoformat()
    return ScanJob(
        job_id=job_id, tenant_id=tenant, status=JobStatus.DONE, created_at=now, completed_at=now, request=ScanRequest(), result=result
    )


def _rows(tenant: str = TENANT) -> str:
    return json.dumps(_fold_current_rows(tenant, None, None), sort_keys=True, default=str)


def _count(monkeypatch, store, name: str) -> list[list[str]]:
    calls: list[list[str]] = []
    method = getattr(store, name)

    def counted(tenant_id, job_ids):
        calls.append(list(job_ids))
        return method(tenant_id, job_ids)

    monkeypatch.setattr(store, name, counted)
    return calls


def _drop_digests(store) -> None:
    store._conn.execute("DELETE FROM scan_finding_digests")
    store._conn.commit()


@pytest.mark.parametrize(
    "scan", [lambda: job(8), lambda: _estate_job(12), lambda: _estate_job(300)], ids=["sla-fixture", "12-agents", "300-agents"]
)
def test_stored_digest_rows_equal_the_rebuilt_rows_without_decoding_the_report(sqlite_store, monkeypatch, scan):
    stored_job = scan()
    sqlite_store.put(stored_job)
    assert persist_finding_digest(sqlite_store, stored_job.tenant_id, stored_job.job_id)

    _fresh_process()
    decoded = _count(monkeypatch, sqlite_store, "jobs_with_versions")
    from_digest = _rows()
    assert decoded == []

    _drop_digests(sqlite_store)
    _fresh_process()
    rebuilt = _rows()
    assert decoded == [[stored_job.job_id]]
    assert json.loads(from_digest)
    assert from_digest == rebuilt


def test_a_tenant_never_reads_another_tenants_digest(sqlite_store):
    mine, theirs = job(8, tenant="tenant-a"), job(8, tenant="tenant-b")
    theirs.job_id = mine.job_id
    theirs.result["findings"][0]["severity"] = "low"
    for scan in (mine, theirs):
        sqlite_store.put(scan)
    assert persist_finding_digest(sqlite_store, "tenant-a", mine.job_id)

    assert [row["job_id"] for row in sqlite_store.finding_digests("tenant-a", [mine.job_id])] == [mine.job_id]
    assert list(sqlite_store.finding_digests("tenant-b", [mine.job_id])) == []
    _fresh_process()
    assert [row["severity"] for row in json.loads(_rows("tenant-a"))] == ["critical"]
    assert [row["severity"] for row in json.loads(_rows("tenant-b"))] == ["low"]


def test_a_missing_digest_falls_back_to_the_rebuild_and_logs_it_once(sqlite_store, monkeypatch, caplog):
    first, second = job(8), job(9, target="repo-b")
    for scan in (first, second):
        sqlite_store.put(scan)
    assert persist_finding_digest(sqlite_store, TENANT, first.job_id)
    decoded = _count(monkeypatch, sqlite_store, "jobs_with_versions")
    expected = None
    with caplog.at_level(logging.INFO, logger="agent_bom.api.finding_fold_jobs"):
        for _ in range(2):
            _fresh_process()
            rows = _rows()
            expected = expected or rows
            assert rows == expected
    assert decoded == [[second.job_id], [second.job_id]]
    assert len([record for record in caplog.records if "findings digest not stored" in record.getMessage()]) == 1


def test_any_write_or_delete_of_the_job_removes_its_digest(sqlite_store):
    scan = job(8)
    sqlite_store.put(scan)
    persist_finding_digest(sqlite_store, TENANT, scan.job_id)
    before = dict(sqlite_store.done_job_versions(TENANT))[scan.job_id]
    sqlite_store.put(scan)
    assert list(sqlite_store.finding_digests(TENANT, [scan.job_id])) == []
    assert dict(sqlite_store.done_job_versions(TENANT))[scan.job_id] != before

    persist_finding_digest(sqlite_store, TENANT, scan.job_id)
    deleted = sqlite_store.delete(scan.job_id, tenant_id=TENANT)
    assert deleted
    orphans = sqlite_store._conn.execute("SELECT COUNT(*) FROM scan_finding_digests").fetchone()[0]
    versions = sqlite_store._conn.execute("SELECT COUNT(*) FROM job_row_versions").fetchone()[0]
    assert (orphans, versions) == (0, 0)


def test_a_digest_from_another_job_version_or_release_is_not_served(sqlite_store, monkeypatch):
    scan = job(8)
    sqlite_store.put(scan)
    persist_finding_digest(sqlite_store, TENANT, scan.job_id)
    monkeypatch.setattr(finding_fold_jobs, "DIGEST_ROW_SCHEMA", finding_fold_jobs.DIGEST_ROW_SCHEMA + 1)
    decoded = _count(monkeypatch, sqlite_store, "jobs_with_versions")
    _fresh_process()
    _rows()
    assert decoded == [[scan.job_id]]


def test_a_deleted_and_recreated_job_never_reuses_a_version(sqlite_store):
    scan = job(8)
    sqlite_store.put(scan)
    first = dict(sqlite_store.done_job_versions(TENANT))[scan.job_id]
    sqlite_store.delete(scan.job_id, tenant_id=TENANT)
    sqlite_store.put(scan)
    assert dict(sqlite_store.done_job_versions(TENANT))[scan.job_id] != first


def test_digests_are_read_a_batch_at_a_time(sqlite_store, monkeypatch):
    monkeypatch.setattr(finding_digests, "READ_BATCH", 2)
    scans = [job(month, target=f"repo-{month}") for month in range(1, 6)]
    for scan in scans:
        sqlite_store.put(scan)
        persist_finding_digest(sqlite_store, TENANT, scan.job_id)
    fetched: list[list[str]] = []
    batches = finding_digests.batches

    def counted(job_ids):
        for batch in batches(job_ids):
            fetched.append(batch)
            yield batch

    monkeypatch.setattr(finding_digests, "batches", counted)
    reader = sqlite_store.finding_digests(TENANT, [scan.job_id for scan in scans])
    next(reader)
    assert len(fetched) == 1
    assert len(list(reader)) == 4
    assert [len(batch) for batch in fetched] == [2, 2, 1]


def test_every_digest_query_names_the_tenant():
    import ast
    import inspect

    from agent_bom.api.storage.finding_digest_schema import DIGEST_TABLE

    tree = ast.parse(inspect.getsource(finding_digests))
    literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    queries = [text for text in literals if "WHERE" in text and ("scan_finding_digests" in text or "j.tenant_id" in text)]
    assert len(queries) >= 2
    assert all("tenant_id = " in text for text in queries), queries
    assert "PRIMARY KEY (tenant_id, job_id)" in DIGEST_TABLE


def test_the_ingest_commits_the_job_and_its_digest_together(sqlite_store, monkeypatch):
    scan = job(8)
    assert store_job_with_digest(sqlite_store, scan)
    version = dict(sqlite_store.done_job_versions(TENANT))[scan.job_id]
    assert [row["job_version"] for row in sqlite_store.finding_digests(TENANT, [scan.job_id])] == [version]
    decoded = _count(monkeypatch, sqlite_store, "jobs_with_versions")
    _fresh_process()
    assert json.loads(_rows())
    assert decoded == []


def test_a_failed_digest_write_rolls_back_the_job_row_with_it(sqlite_store, monkeypatch):
    scan = job(8)

    def broken(*_args):
        raise RuntimeError("disk full")

    monkeypatch.setattr(finding_digests, "digest_values", broken)
    with pytest.raises(RuntimeError):
        store_job_with_digest(sqlite_store, scan)
    assert sqlite_store.get(scan.job_id, tenant_id=TENANT) is None


def test_a_store_without_digests_stores_the_job_alone():
    from agent_bom.api.store import InMemoryJobStore

    store = InMemoryJobStore()
    scan = job(8)
    assert not store_job_with_digest(store, scan)
    assert store.get(scan.job_id, tenant_id=TENANT) is not None
