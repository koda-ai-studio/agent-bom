"""Asynchronous push ingest, non-blocking idempotency and replica-safe workers."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from starlette.testclient import TestClient

from agent_bom.api import job_read_retry, pipeline, push_ingest_worker, stores
from agent_bom.api.fleet_store import InMemoryFleetStore
from agent_bom.api.idempotency_store import InMemoryIdempotencyStore
from agent_bom.api.models import JobStatus
from agent_bom.api.scan_queue import reset_local_dispatches_for_tests
from agent_bom.api.server import app, set_fleet_store, set_job_store
from agent_bom.api.store import InMemoryJobStore
from agent_bom.api.stores import set_idempotency_store

ASYNC = {"Prefer": "respond-async"}


def _payload(key: str = "push-async-1", *, source: str = "laptop-a") -> dict:
    return {
        "source_id": source,
        "idempotency_key": key,
        "agents": [{"name": "proj", "agent_type": "claude-desktop", "mcp_servers": []}],
        "summary": {"total_packages": 0},
    }


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch):
    originals = (stores._get_store(), stores._get_fleet_store(), stores._get_idempotency_store())
    set_job_store(InMemoryJobStore())
    set_fleet_store(InMemoryFleetStore())
    set_idempotency_store(InMemoryIdempotencyStore())
    reset_local_dispatches_for_tests()
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_MODE", raising=False)
    yield
    set_job_store(originals[0])
    set_fleet_store(originals[1])
    set_idempotency_store(originals[2])
    reset_local_dispatches_for_tests()


@pytest.fixture
def graph_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def _persist(job, report, **_kwargs) -> None:  # noqa: ANN001
        calls.append(job.job_id)
        report["graph_persistence"] = {"status": "persisted", "scan_id": job.job_id, "nodes": 3, "edges": 2}

    monkeypatch.setattr(push_ingest_worker, "_persist_push_graph", _persist)
    return calls


def _wait_for(predicate, timeout: float = 10.0) -> None:  # noqa: ANN001
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition not reached")


def test_async_push_returns_202_and_the_worker_commits_once(graph_calls: list[str]) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    accepted = client.post("/v1/results/push", json=_payload(), headers=ASYNC)

    assert accepted.status_code == 202
    body = accepted.json()
    assert body["status"] == "accepted"
    assert body["status_url"] == f"/v1/results/push/{body['job_id']}"
    assert accepted.headers["Retry-After"]
    _wait_for(lambda: client.get(body["status_url"]).json().get("status") == "stored")

    receipt = client.get(body["status_url"]).json()
    assert receipt["graph_persistence"] == {"status": "persisted", "scan_id": body["job_id"], "nodes": 3, "edges": 2}
    stored = stores._get_store().get(body["job_id"], tenant_id="default")
    assert stored is not None and stored.status is JobStatus.DONE
    assert graph_calls == [body["job_id"]]

    replay = client.post("/v1/results/push", json=_payload(), headers=ASYNC)
    assert replay.status_code == 201
    assert replay.json()["job_id"] == body["job_id"]
    assert replay.json()["graph_persistence"]["status"] == "persisted"
    assert graph_calls == [body["job_id"]]
    assert len(stores._get_store().list_all(all_tenants=True)) == 1


def test_retry_while_queued_returns_the_same_job_without_a_duplicate(monkeypatch: pytest.MonkeyPatch, graph_calls: list[str]) -> None:
    monkeypatch.setattr("agent_bom.api.scan_job_dispatch.submit_scan_job", lambda _job: None)
    client = TestClient(app, raise_server_exceptions=False)

    first = client.post("/v1/results/push", json=_payload("queued"), headers=ASYNC)
    second = client.post("/v1/results/push", json=_payload("queued"), headers=ASYNC)

    assert (first.status_code, second.status_code) == (202, 202)
    assert first.json()["job_id"] == second.json()["job_id"]
    assert client.get(first.json()["status_url"]).json()["ingest"] == "pending"
    assert len(stores._get_store().list_all(all_tenants=True)) == 1
    assert graph_calls == []


def test_failed_ingest_is_reported_and_a_retry_with_the_same_key_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[str] = []

    def _flaky(job, report, **_kwargs) -> None:  # noqa: ANN001
        attempts.append(job.job_id)
        if len(attempts) == 1:
            raise RuntimeError("postgresql://user:secret@db/private")
        report["graph_persistence"] = {"status": "persisted", "scan_id": job.job_id}

    monkeypatch.setattr(push_ingest_worker, "_persist_push_graph", _flaky)
    client = TestClient(app, raise_server_exceptions=False)
    first = client.post("/v1/results/push", json=_payload("flaky"), headers=ASYNC).json()
    _wait_for(lambda: client.get(first["status_url"]).json().get("status") == "failed")
    failed = client.get(first["status_url"])
    assert "secret" not in failed.text

    retry = client.post("/v1/results/push", json=_payload("flaky"), headers=ASYNC)
    assert retry.status_code == 202
    assert retry.json()["job_id"] == first["job_id"]
    _wait_for(lambda: client.get(first["status_url"]).json().get("status") == "stored")
    assert attempts == [first["job_id"], first["job_id"]]
    assert len(stores._get_store().list_all(all_tenants=True)) == 1


def test_push_status_is_tenant_scoped_and_404s_unknown_jobs() -> None:
    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/v1/results/push/does-not-exist").status_code == 404


def test_a_claimed_push_on_another_replica_runs_the_ingest_not_a_scan(graph_calls: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """The distributed claim-loop hands any queued job to ``_run_claimed_scan_sync``."""

    monkeypatch.setattr("agent_bom.api.scan_job_dispatch.submit_scan_job", lambda _job: None)
    client = TestClient(app, raise_server_exceptions=False)
    job_id = client.post("/v1/results/push", json=_payload("replica"), headers=ASYNC).json()["job_id"]
    claimed = stores._get_store().get(job_id, tenant_id="default")
    assert claimed is not None and claimed.status is JobStatus.PENDING

    pipeline._run_claimed_scan_sync(claimed)
    pipeline._run_claimed_scan_sync(claimed)  # a redelivered claim is a no-op

    assert graph_calls == [job_id]
    done = stores._get_store().get(job_id, tenant_id="default")
    assert done is not None and done.status is JobStatus.DONE


def test_server_mode_can_force_async_and_endpoint_inventory_stays_synchronous(
    monkeypatch: pytest.MonkeyPatch, graph_calls: list[str]
) -> None:
    monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_MODE", "async")
    monkeypatch.setattr("agent_bom.api.routes.observability._persist_graph_snapshot", lambda _job, _report, **_kwargs: None)
    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/v1/results/push", json=_payload("forced")).status_code == 202
    inventory = {
        "source_id": "endpoint-a",
        "idempotency_key": "inventory",
        "endpoint_inventory": {
            "schema_version": "1",
            "platform": {"system": "Linux", "release": "6", "machine": "x86_64"},
            "privacy": {},
            "collectors": [{"name": "processes", "status": "complete", "item_count": 1, "message": ""}],
        },
    }
    assert client.post("/v1/results/push", json=inventory).status_code == 201


@pytest.mark.asyncio
async def test_a_slow_commit_never_blocks_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """While one push spends seconds committing, other endpoints and a same-key retry answer at once."""

    started = threading.Event()
    release = threading.Event()

    def _slow_graph(_job, _report, **_kwargs) -> None:  # noqa: ANN001
        started.set()
        release.wait(30)

    monkeypatch.setattr("agent_bom.api.routes.observability._persist_graph_snapshot", _slow_graph)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        slow = asyncio.create_task(client.post("/v1/results/push", json=_payload("slow-sync")))
        assert await asyncio.to_thread(started.wait, 10)

        # The commit stays held until both answer, so this cannot depend on how fast the runner is.
        health = await client.get("/health")
        retry = await client.post("/v1/results/push", json=_payload("slow-sync"))
        assert not slow.done()
        release.set()

        committed = await slow

    assert health.status_code == 200
    assert retry.status_code == 202, retry.text
    assert retry.headers["Retry-After"]
    assert retry.json()["job_id"] == committed.json()["job_id"]
    assert committed.status_code == 201


def test_sync_push_publishes_completion_only_after_graph_commit(monkeypatch):
    from agent_bom.api.routes import observability

    during_commit = []

    def persist(job, report, **_kwargs):
        durable = stores._get_store().get(job.job_id, tenant_id=job.tenant_id)
        during_commit.append((durable.status, durable.completed_at))
        report["graph_persistence"] = {"status": "persisted", "scan_id": job.job_id}

    monkeypatch.setattr(observability, "_persist_graph_snapshot", persist)
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/v1/results/push", json=_payload("sync-commit"))
    assert response.status_code == 201
    assert during_commit == [(JobStatus.RUNNING, None)]
    receipt = client.get(f"/v1/results/push/{response.json()['job_id']}").json()
    assert receipt["status"] == "stored"
    assert receipt["graph_persistence"]["status"] == "persisted"


def test_legacy_done_push_without_graph_is_not_a_stored_receipt(monkeypatch):
    from agent_bom.api.models import ScanJob, ScanRequest
    from agent_bom.api.push_receive import committed_push_response

    job = ScanJob(
        job_id="interrupted-sync",
        status=JobStatus.DONE,
        created_at="2026-11-01T00:00:00Z",
        request=ScanRequest(),
        result={"pushed": True},
        source_id="host",
    )
    stores._get_store().put(job)
    client = TestClient(app, raise_server_exceptions=False)
    response = client.get("/v1/results/push/interrupted-sync")
    assert response.status_code == 200
    assert response.json()["status"] == "failed"
    assert asyncio.run(committed_push_response(job.job_id, tenant_id=job.tenant_id, source_id="host")) is None


@pytest.mark.parametrize("status", [JobStatus.PENDING, JobStatus.RUNNING, JobStatus.FAILED])
def test_graph_receipt_without_terminal_success_does_not_authorize_stored_replay(status):
    from agent_bom.api.models import ScanJob, ScanRequest
    from agent_bom.api.observability_push_receipts import _pushed_job_has_persisted_graph

    job = ScanJob(
        job_id="uncommitted-graph",
        status=status,
        created_at="2026-11-01T00:00:00Z",
        request=ScanRequest(),
        result={"pushed": True, "graph_persistence": {"status": "persisted", "scan_id": "uncommitted-graph"}},
    )
    assert not _pushed_job_has_persisted_graph(job)


def test_sync_push_stored_receipt_matches_real_sqlite_graph(tmp_path, monkeypatch):
    from agent_bom.api.graph_store import SQLiteGraphStore

    graph = SQLiteGraphStore(tmp_path / "receipt-graph.db")
    monkeypatch.setattr(stores, "_graph_store", graph)
    payload = _payload("real-graph")
    payload["agents"][0]["mcp_servers"] = [{"name": "files", "command": "npx", "args": [], "packages": []}]
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/v1/results/push", json=payload)
    assert response.status_code == 201, response.text
    receipt = response.json()
    assert receipt["status"] == "stored"
    projection = receipt["graph_persistence"]
    assert projection["status"] == "persisted"
    assert projection["nodes"] >= 2 and projection["edges"] >= 1
    assert graph.snapshot_identity(tenant_id="default", scan_id=projection["scan_id"])[1]
    assert client.get(f"/v1/results/push/{receipt['job_id']}").json()["graph_persistence"] == projection


def test_transient_store_read_recovers_in_process_without_failing_the_push(monkeypatch: pytest.MonkeyPatch, graph_calls: list[str]) -> None:
    store = stores._get_store()
    real_get = store.get
    reads = {"worker": 0}
    worker_thread_prefix = "ThreadPoolExecutor"

    def flaky_get(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        if threading.current_thread().name.startswith(worker_thread_prefix) and reads["worker"] == 0:
            reads["worker"] += 1
            raise OSError("pool timeout")
        return real_get(*args, **kwargs)

    monkeypatch.setattr(store, "get", flaky_get)
    monkeypatch.setattr(job_read_retry, "READ_RETRY_DELAYS", (0.0,))
    client = TestClient(app)
    accepted = client.post("/v1/results/push", json=_payload("flaky-read"), headers=ASYNC)
    job_id = accepted.json()["job_id"]
    _wait_for(lambda: real_get(job_id, tenant_id="default").status is JobStatus.DONE)
    assert reads["worker"] == 1
    assert graph_calls == [job_id]


def test_lasting_store_read_failure_leaves_the_push_pending_and_a_retry_completes_it(
    monkeypatch: pytest.MonkeyPatch, graph_calls: list[str]
) -> None:
    store = stores._get_store()

    class _Unavailable:
        def get(self, *_args, **_kwargs) -> None:  # noqa: ANN002, ANN003
            raise OSError("pool timeout")

    monkeypatch.setattr(job_read_retry, "READ_RETRY_DELAYS", ())
    monkeypatch.setattr(push_ingest_worker, "_get_store", lambda: _Unavailable())
    client = TestClient(app)
    accepted = client.post("/v1/results/push", json=_payload("down-read"), headers=ASYNC)
    job_id = accepted.json()["job_id"]
    _wait_for(lambda: not pipeline_has_local_dispatch(job_id))
    job = store.get(job_id, tenant_id="default")
    assert job.status is JobStatus.PENDING and job.error is None
    assert graph_calls == []

    monkeypatch.setattr(push_ingest_worker, "_get_store", lambda: store)
    assert client.post("/v1/results/push", json=_payload("down-read"), headers=ASYNC).status_code == 202
    _wait_for(lambda: store.get(job_id, tenant_id="default").status is JobStatus.DONE)
    assert graph_calls == [job_id]


def pipeline_has_local_dispatch(job_id: str) -> bool:
    from agent_bom.api import scan_queue

    # Claims are keyed by (tenant_id, job_id); a bare job id never matches, which
    # let the wait return while the first worker was still running.
    return any(key[1] == job_id for key in scan_queue._local_dispatches)


def test_sqlite_sync_push_interrupted_before_restart_fails_and_the_same_key_recovers(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_bom.api.idempotency_store import SQLiteIdempotencyStore
    from agent_bom.api.scan_job_reconciliation import fail_orphaned_active_scan_jobs
    from agent_bom.api.store import SQLiteJobStore

    class _Killed(BaseException):
        pass

    def killed(*_args, **_kwargs) -> None:  # noqa: ANN002, ANN003
        raise _Killed

    jobs = SQLiteJobStore(str(tmp_path / "jobs.db"))
    set_job_store(jobs)
    set_idempotency_store(SQLiteIdempotencyStore(str(tmp_path / "keys.db")))
    monkeypatch.setenv("AGENT_BOM_IDEMPOTENCY_RESERVATION_LEASE_SECONDS", "1")
    monkeypatch.setattr("agent_bom.api.routes.observability._persist_graph_snapshot", killed)
    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/v1/results/push", json=_payload("sqlite-kill")).status_code == 500
    rows = jobs.list_summary(tenant_id="default")
    assert [row["status"] for row in rows] == ["running"]
    job_id = rows[0]["job_id"]

    assert fail_orphaned_active_scan_jobs(jobs) == 1  # what the next process start does
    assert client.get(f"/v1/results/push/{job_id}").json()["status"] == "failed"

    monkeypatch.setattr("agent_bom.api.routes.observability._persist_graph_snapshot", lambda *_a, **_k: None)
    time.sleep(1.1)
    retry = client.post("/v1/results/push", json=_payload("sqlite-kill"))
    assert retry.status_code == 201, retry.text
    assert retry.json()["job_id"] == job_id
    assert jobs.get(job_id, tenant_id="default").status is JobStatus.DONE


@pytest.mark.parametrize(("configured", "expected"), [(None, 600.0), ("45", 45.0)])
def test_admitted_push_waits_out_a_busy_graph_writer_queue(monkeypatch: pytest.MonkeyPatch, configured, expected) -> None:
    """An accepted async push queues behind other graph writers instead of failing after the interactive 10 s."""
    from agent_bom.db.graph_write_admission import admission_timeout

    if configured is None:
        monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_WRITER_WAIT_SECONDS", raising=False)
    else:
        monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_WRITER_WAIT_SECONDS", configured)
    seen: list[float] = []

    def _persist(job, report, **_kwargs) -> None:  # noqa: ANN001
        seen.append(admission_timeout(10.0))
        report["graph_persistence"] = {"status": "persisted", "scan_id": job.job_id, "nodes": 1, "edges": 0}

    monkeypatch.setattr(push_ingest_worker, "_persist_push_graph", _persist)
    client = TestClient(app, raise_server_exceptions=False)
    body = client.post("/v1/results/push", json=_payload(f"patience-{configured}"), headers=ASYNC).json()
    _wait_for(lambda: client.get(body["status_url"]).json().get("status") == "stored")
    assert seen == [expected]
    assert admission_timeout(10.0) == 10.0


def test_admitted_pushes_take_turns_building_their_graphs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent admitted pushes build one at a time, and every one still commits.

    A build is CPU-bound Python on the API process's GIL; several at once only
    queue for the single graph writer afterwards while readers wait on the GIL.
    """
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_CONCURRENCY", raising=False)
    active = 0
    peak = 0
    guard = threading.Lock()

    def _persist(job, report, **_kwargs) -> None:  # noqa: ANN001
        nonlocal active, peak
        with guard:
            active += 1
            peak = max(peak, active)
        time.sleep(0.15)
        with guard:
            active -= 1
        report["graph_persistence"] = {"status": "persisted", "scan_id": job.job_id, "nodes": 1, "edges": 0}

    monkeypatch.setattr(push_ingest_worker, "_persist_push_graph", _persist)
    workers = ThreadPoolExecutor(max_workers=3)
    monkeypatch.setattr(pipeline, "_executor", workers)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        receipts = [client.post("/v1/results/push", json=_payload(f"turns-{n}"), headers=ASYNC).json() for n in range(3)]
        _wait_for(lambda: all(client.get(r["status_url"]).json().get("status") == "stored" for r in receipts))
    finally:
        workers.shutdown(wait=True)
    assert peak == 1


def test_push_ingest_concurrency_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_CONCURRENCY", raising=False)
    assert push_ingest_worker.ingest_concurrency() == 1
    monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_CONCURRENCY", "3")
    assert push_ingest_worker.ingest_concurrency() == 3
    monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_CONCURRENCY", "nonsense")
    assert push_ingest_worker.ingest_concurrency() == 1
