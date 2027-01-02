"""Stored findings digests on a live Postgres: tenant RLS, job lifecycle and the decode fallback."""

from __future__ import annotations

import json
import logging
import os
import threading
from contextlib import contextmanager
from uuid import uuid4

import pytest

from agent_bom.api import finding_fold_jobs, finding_walk_cache
from agent_bom.api.finding_digest_persist import store_job_with_digest
from tests.api.test_scan_job_sla_history import job

pytestmark = pytest.mark.skipif(not os.environ.get("AGENT_BOM_POSTGRES_URL"), reason="requires restricted-role Postgres")

SHARED_ID = "shared-job"


@contextmanager
def tenant_scope(tenant):
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant

    token = set_current_tenant(tenant)
    try:
        yield
    finally:
        reset_current_tenant(token)


@pytest.fixture
def store(monkeypatch):
    from agent_bom.api import stores
    from agent_bom.api.compliance_hub_store import InMemoryComplianceHubStore, set_compliance_hub_store
    from agent_bom.api.postgres_common import _new_application_pool
    from agent_bom.api.postgres_job_store import PostgresJobStore

    monkeypatch.setattr(finding_fold_jobs, "_fallback_logged", threading.Event())
    pool = _new_application_pool(min_size=1, max_size=2)
    original = stores._store
    live = PostgresJobStore(pool=pool)
    stores.set_job_store(live)
    set_compliance_hub_store(InMemoryComplianceHubStore())
    _fresh_process()
    try:
        yield live
    finally:
        stores.set_job_store(original)
        set_compliance_hub_store(None)
        _fresh_process()
        pool.close()


def _fresh_process() -> None:
    finding_fold_jobs.clear()
    finding_walk_cache.clear()


def _tenants() -> tuple[str, str]:
    suffix = uuid4().hex
    return f"digest-a-{suffix}", f"digest-b-{suffix}"


def _job(tenant: str, **kwargs):
    row = job(8, tenant=tenant, **kwargs)
    row.job_id = SHARED_ID
    return row


@contextmanager
def _sql(store):
    from agent_bom.api.postgres_common import _tenant_connection

    with _tenant_connection(store._pool) as conn:
        yield conn
        conn.commit()


def _rows(tenant: str) -> list[dict]:
    from agent_bom.api.scan_finding_read import _fold_current_rows

    return json.loads(json.dumps(_fold_current_rows(tenant, None, None), sort_keys=True, default=str))


def _digest_count(store, tenant: str) -> int:
    with tenant_scope(tenant), _sql(store) as conn:
        return conn.execute("SELECT count(*) FROM scan_finding_digests").fetchone()[0]


def test_another_tenant_cannot_read_change_or_delete_a_digest(store):
    a, b = _tenants()
    with tenant_scope(a):
        assert store_job_with_digest(store, _job(a))
    assert _digest_count(store, a) == 1

    with tenant_scope(b):
        assert list(store.finding_digests(b, [SHARED_ID])) == []
        with _sql(store) as conn:
            # No tenant filter in the SQL: only the RLS policy keeps A's row out.
            assert conn.execute("SELECT count(*) FROM scan_finding_digests").fetchone()[0] == 0
            assert conn.execute("UPDATE scan_finding_digests SET row_count = 0").rowcount == 0
            assert conn.execute("DELETE FROM scan_finding_digests").rowcount == 0
        with pytest.raises(Exception, match="row-level security"), _sql(store) as conn:
            conn.execute(
                "INSERT INTO scan_finding_digests (tenant_id, job_id, job_version, row_schema, inputs, horizon, row_count,"
                " history_rows, slim_job, packed_rows) VALUES (%s, 'planted', '1', 'x', '[]', NULL, 0, 0, '', '')",
                (a,),
            )

    with tenant_scope(a):
        stored = list(store.finding_digests(a, [SHARED_ID]))
    assert [row["job_id"] for row in stored] == [SHARED_ID]
    assert stored[0]["row_count"] == 1
    assert _digest_count(store, a) == 1


def test_a_findings_read_is_never_served_from_another_tenants_digest(store):
    a, b = _tenants()
    with tenant_scope(a):
        assert store_job_with_digest(store, _job(a))
        assert len(_rows(a)) == 1
    with tenant_scope(b):
        # Same job id, no findings, and no digest of its own: B's read must decode B's job.
        store.put(_job(b, findings=[]))
        assert _rows(b) == []
    _fresh_process()
    with tenant_scope(b):
        assert _rows(b) == []
    with tenant_scope(a):
        assert len(_rows(a)) == 1


def test_deleting_a_job_deletes_its_digest(store):
    a, b = _tenants()
    with tenant_scope(a):
        assert store_job_with_digest(store, _job(a))
    with tenant_scope(b):
        assert store_job_with_digest(store, _job(b))
    with tenant_scope(a):
        deleted = store.delete(SHARED_ID, tenant_id=a)
        assert deleted
    assert _digest_count(store, a) == 0
    assert _digest_count(store, b) == 1


def test_a_rewritten_job_drops_its_digest_until_one_is_stored_again(store):
    a, _ = _tenants()
    with tenant_scope(a):
        assert store_job_with_digest(store, _job(a))
        store.put(_job(a, findings=[]))
    assert _digest_count(store, a) == 0
    _fresh_process()
    with tenant_scope(a):
        assert _rows(a) == []


def test_a_missing_digest_falls_back_to_the_decode_and_logs_once(store, caplog):
    a, _ = _tenants()
    with tenant_scope(a):
        assert store_job_with_digest(store, _job(a))
        expected = _rows(a)
        with _sql(store) as conn:
            assert conn.execute("DELETE FROM scan_finding_digests").rowcount == 1
    _fresh_process()
    with caplog.at_level(logging.INFO, logger=finding_fold_jobs.__name__), tenant_scope(a):
        assert _rows(a) == expected
        _fresh_process()
        assert _rows(a) == expected
    fallbacks = [record for record in caplog.records if "findings digest not stored" in record.getMessage()]
    assert len(fallbacks) == 1


def test_trend_metadata_follows_tenant_and_row_version(store, monkeypatch):
    from agent_bom.api.overview_projection import _trend_jobs

    a, b = _tenants()
    for tenant, score in ((a, 20), (b, 80)):
        with tenant_scope(tenant):
            report = _job(tenant)
            report.result["posture_scorecard"] = {"score": score}
            assert store_job_with_digest(store, report)
    _fresh_process()
    with monkeypatch.context() as patch:
        patch.setattr(store, "jobs_with_versions", lambda *a: pytest.fail("full report loaded"))
        for tenant, score in ((b, 80), (a, 20)):
            with tenant_scope(tenant):
                (current,) = _trend_jobs(store, tenant)
                assert current.tenant_id == tenant
                assert current.result["posture_scorecard"]["score"] == score
    with tenant_scope(a):
        changed = _job(a)
        changed.result["posture_scorecard"] = {"score": 55}
        store.put(changed)
        assert _trend_jobs(store, a)[0].result["posture_scorecard"]["score"] == 55
