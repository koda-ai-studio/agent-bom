"""After an ingest commits, the default findings page's scan rows are folded before the first read asks."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from agent_bom.api import finding_fold_jobs, finding_walk_cache, findings_first_page_prewarm, scan_finding_read
from agent_bom.api.finding_digest_persist import store_job_with_digest
from agent_bom.api.server import app
from tests.api.test_scan_job_sla_history import job
from tests.auth_helpers import disable_trusted_proxy_env, enable_trusted_proxy_env, proxy_headers

TENANT = "history-tenant"


@pytest.fixture
def sqlite_store(tmp_path, monkeypatch):
    from agent_bom.api import stores
    from agent_bom.api.compliance_hub_store import InMemoryComplianceHubStore, set_compliance_hub_store
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.setattr("agent_bom.api.campaign_reconciliation.poll_campaign_reconciliation", lambda: None)
    original = stores._store
    store = SQLiteJobStore(str(tmp_path / "jobs.db"))
    stores.set_job_store(store)
    set_compliance_hub_store(InMemoryComplianceHubStore())
    enable_trusted_proxy_env()
    finding_fold_jobs.clear()
    finding_walk_cache.clear()
    yield store
    assert findings_first_page_prewarm.wait_idle(30)
    stores.set_job_store(original)
    set_compliance_hub_store(None)
    disable_trusted_proxy_env()
    finding_fold_jobs.clear()
    finding_walk_cache.clear()


def _read(tenant: str = TENANT) -> list[dict]:
    with TestClient(app) as client:
        client.headers.update(proxy_headers(role="analyst", tenant=tenant))
        response = client.get("/v1/findings", params={"limit": 100})
    assert response.status_code == 200, response.text
    return response.json()["findings"]


def _count_folds(monkeypatch) -> list[str]:
    folds: list[str] = []
    real = scan_finding_read._fold_current_rows

    def counted(tenant_id, *args):
        folds.append(tenant_id)
        return real(tenant_id, *args)

    monkeypatch.setattr(scan_finding_read, "_fold_current_rows", counted)
    return folds


def test_a_committed_push_folds_the_default_page_before_the_first_read(sqlite_store, monkeypatch):
    store_job_with_digest(sqlite_store, job(8))
    folds = _count_folds(monkeypatch)
    assert findings_first_page_prewarm.schedule(TENANT)
    assert findings_first_page_prewarm.wait_idle(30)
    assert folds == [TENANT]

    rows = _read()
    assert folds == [TENANT], "the first read folded again"
    finding_walk_cache.clear()
    assert _stable(_read()) == _stable(rows)


def _stable(rows: list[dict]) -> list[dict]:
    """Rows without the per-read graph state: whether a current-graph build is running when the page is projected."""
    return [{key: value for key, value in row.items() if key != "graph_reachability_not_assessed_reason"} for row in rows]


def test_the_warm_up_never_serves_another_tenant(sqlite_store, monkeypatch):
    store_job_with_digest(sqlite_store, job(8))
    store_job_with_digest(sqlite_store, job(8, tenant="other-tenant", findings=[]))
    findings_first_page_prewarm.schedule(TENANT)
    assert findings_first_page_prewarm.wait_idle(30)
    assert _read("other-tenant") == []
    assert len(_read()) == 1


def test_the_warm_up_is_off_with_the_cross_request_cache(sqlite_store, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_FINDING_WALK_CACHE", "0")
    assert not findings_first_page_prewarm.schedule(TENANT)
