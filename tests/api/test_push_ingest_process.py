"""Admitted pushes ingest in a spawned child when every written store is a shared SQLite file."""

from __future__ import annotations

import os
import time

import pytest
from starlette.testclient import TestClient

from agent_bom.api import finding_fold_jobs, push_ingest_process, push_ingest_worker, stores
from agent_bom.api.fleet_store import InMemoryFleetStore
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.idempotency_store import InMemoryIdempotencyStore
from agent_bom.api.models import JobStatus
from agent_bom.api.scan_queue import reset_local_dispatches_for_tests
from agent_bom.api.server import app, set_fleet_store, set_job_store
from agent_bom.api.store import InMemoryJobStore, SQLiteJobStore
from agent_bom.api.stores import set_idempotency_store

ASYNC = {"Prefer": "respond-async"}


def _payload(key: str, source: str = "laptop-a") -> dict:
    return {
        "source_id": source,
        "idempotency_key": key,
        "agents": [
            {
                "name": "proj",
                "agent_type": "claude-desktop",
                "mcp_servers": [
                    {"name": "files", "command": "npx", "packages": [{"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"}]}
                ],
            }
        ],
        "summary": {"total_packages": 1},
    }


def _crash_child(*_args: object) -> bool:
    os._exit(3)


def _hang_child(*_args: object) -> bool:
    time.sleep(60)
    return True


@pytest.fixture
def sqlite_estate(tmp_path, monkeypatch: pytest.MonkeyPatch):
    jobs_db, graph_db = tmp_path / "jobs.db", tmp_path / "graph.db"
    monkeypatch.setenv("AGENT_BOM_DB", str(jobs_db))
    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(graph_db))
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_ISOLATION", raising=False)
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_MODE", raising=False)
    originals = (stores._get_store(), stores._get_fleet_store(), stores._get_idempotency_store(), stores._graph_store)
    jobs = SQLiteJobStore(str(jobs_db))
    set_job_store(jobs)
    stores._graph_store = SQLiteGraphStore(graph_db)
    set_fleet_store(InMemoryFleetStore())
    set_idempotency_store(InMemoryIdempotencyStore())
    reset_local_dispatches_for_tests()
    push_ingest_process.shutdown_pool()
    yield jobs
    push_ingest_process.shutdown_pool()
    set_job_store(originals[0])
    set_fleet_store(originals[1])
    set_idempotency_store(originals[2])
    stores._graph_store = originals[3]
    reset_local_dispatches_for_tests()


def _wait_status(client: TestClient, url: str, want: set[str], timeout: float = 90.0) -> str:
    deadline = time.monotonic() + timeout
    status = ""
    while time.monotonic() < deadline:
        status = str(client.get(url).json().get("status"))
        if status in want:
            return status
        time.sleep(0.1)
    raise AssertionError(f"push stayed {status!r}")


def test_eligibility_needs_shared_sqlite_stores(sqlite_estate, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_CONCURRENCY", raising=False)
    assert push_ingest_process.process_isolation_enabled()
    # Children have their own interpreter: two build while a third push waits (measured; see the sizing guide).
    assert push_ingest_worker.ingest_concurrency() == 2
    monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_ISOLATION", "thread")
    assert not push_ingest_process.process_isolation_enabled()
    assert push_ingest_worker.ingest_concurrency() == 1
    monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_ISOLATION")
    set_job_store(InMemoryJobStore())
    assert not push_ingest_process.process_isolation_enabled()


def test_a_child_commits_the_push_and_the_api_process_reacts(sqlite_estate) -> None:
    committed: list[str] = []
    push_ingest_worker.register_push_commit_listener(committed.append)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        receipt = client.post("/v1/results/push", json=_payload("child-1"), headers=ASYNC).json()
        assert _wait_status(client, receipt["status_url"], {"stored", "failed"}) == "stored"
        # The job row is stored by the child; the API process reacts once the child returns.
        deadline = time.monotonic() + 30
        while not committed and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        push_ingest_worker._COMMIT_LISTENERS.remove(committed.append)
    pids = push_ingest_process.pool_workers()["pids"]
    assert pids and os.getpid() not in pids
    job = sqlite_estate.get(receipt["job_id"], tenant_id="default")
    assert job.status is JobStatus.DONE
    assert job.result["graph_persistence"]["status"] == "persisted"
    _resolved, generation = SQLiteGraphStore(os.environ["AGENT_BOM_GRAPH_DB"]).snapshot_identity(
        tenant_id="default", scan_id=str(job.result.get("scan_id") or job.job_id)
    )
    assert generation
    assert committed == ["default"]


def test_the_child_stores_the_findings_digest_of_the_row_it_committed(sqlite_estate) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    receipt = client.post("/v1/results/push", json=_payload("child-digest"), headers=ASYNC).json()
    # The digest commits with the job row: the first moment the push reads as stored, it is there.
    assert _wait_status(client, receipt["status_url"], {"stored", "failed"}) == "stored"
    job_id = receipt["job_id"]
    version = dict(sqlite_estate.done_job_versions("default"))[job_id]
    digests = list(sqlite_estate.finding_digests("default", [job_id]))
    assert [(row["job_id"], row["job_version"]) for row in digests] == [(job_id, version)]
    assert digests[0]["row_schema"] == finding_fold_jobs.row_schema()


def test_a_crashed_child_fails_the_job_and_the_same_key_recovers(sqlite_estate, monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    real_entry = push_ingest_worker.ingest_admitted_push_in_this_process
    monkeypatch.setattr(push_ingest_worker, "ingest_admitted_push_in_this_process", _crash_child)
    first = client.post("/v1/results/push", json=_payload("child-crash"), headers=ASYNC).json()
    assert _wait_status(client, first["status_url"], {"stored", "failed"}) == "failed"
    monkeypatch.setattr(push_ingest_worker, "ingest_admitted_push_in_this_process", real_entry)
    assert push_ingest_process.process_isolation_enabled()
    retry = client.post("/v1/results/push", json=_payload("child-crash"), headers=ASYNC)
    assert retry.status_code in {200, 201, 202}, retry.text
    body = retry.json()
    assert body["job_id"] == first["job_id"]
    assert _wait_status(client, body["status_url"], {"stored", "failed"}) == "stored"


def test_a_hung_child_is_killed_and_its_job_failed(sqlite_estate, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(push_ingest_worker, "ingest_admitted_push_in_this_process", _hang_child)
    monkeypatch.setattr(push_ingest_worker, "child_timeout_seconds", lambda: 3)
    client = TestClient(app, raise_server_exceptions=False)
    receipt = client.post("/v1/results/push", json=_payload("child-hang"), headers=ASYNC).json()
    assert _wait_status(client, receipt["status_url"], {"stored", "failed"}, timeout=60) == "failed"
    assert push_ingest_process.pool_workers()["pools"].get("ingest", []) == []


_DYING_PARENT = """
import os, sys
from agent_bom.api import push_ingest_process
pool = push_ingest_process._get_pool(1)
pool.submit(os.getpid).result(timeout=120)
print(" ".join(map(str, push_ingest_process.pool_workers()["pids"])), flush=True)
os._exit(0)
"""


def _running(psutil, pid: int) -> bool:  # noqa: ANN001
    """Whether ``pid`` is a live, non-zombie process; one that exits mid-check is not."""
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def test_a_child_that_exits_during_the_liveness_check_counts_as_gone(monkeypatch) -> None:
    psutil = pytest.importorskip("psutil")

    def vanished(pid: int):  # noqa: ANN202
        raise psutil.NoSuchProcess(pid)

    monkeypatch.setattr(psutil, "Process", vanished)
    assert _running(psutil, os.getpid()) is False


def test_children_exit_when_the_api_process_dies(sqlite_estate, tmp_path) -> None:
    """An API process killed without shutdown leaves no ingest child behind."""
    import subprocess
    import sys

    psutil = pytest.importorskip("psutil")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    # The child inherits stdout, so read the pid line instead of waiting for EOF.
    parent = subprocess.Popen([sys.executable, "-c", _DYING_PARENT], env=env, stdout=subprocess.PIPE, text=True, cwd=tmp_path)
    try:
        pids = [int(pid) for pid in (parent.stdout.readline() if parent.stdout else "").split()]
        assert parent.wait(120) == 0
    finally:
        if parent.poll() is None:
            parent.kill()
    assert pids

    def alive() -> bool:
        return any(_running(psutil, pid) for pid in pids)

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and alive():
        time.sleep(0.2)
    assert not alive()


def _projection_contents(store, identity: str):  # noqa: ANN001, ANN202
    graph = store._projection_store.load_graph(tenant_id="default", scan_id=identity)
    edges = {(e.source, e.target, str(getattr(e.relationship, "value", e.relationship))) for e in graph.edges}
    return set(graph.nodes), edges, len(graph.attack_paths)


def test_the_current_estate_rebuild_runs_in_a_child_and_matches_an_in_process_rebuild(sqlite_estate, tmp_path, monkeypatch) -> None:
    from agent_bom.api.current_graph import CurrentGraphStore

    rebuilt_in_child: list[str] = []
    real_rebuild = push_ingest_process.run_rebuild_child

    def recording(entry, *args):  # noqa: ANN001, ANN202
        rebuilt_in_child.append(args[3])
        return real_rebuild(entry, *args)

    monkeypatch.setattr(push_ingest_process, "run_rebuild_child", recording)
    client = TestClient(app, raise_server_exceptions=False)
    for key, source in (("rebuild-1", "laptop-a"), ("rebuild-2", "laptop-b")):
        receipt = client.post("/v1/results/push", json=_payload(key, source=source), headers=ASYNC).json()
        assert _wait_status(client, receipt["status_url"], {"stored", "failed"}) == "stored"
    # The process's own current-estate wrapper: one per projection file.
    from agent_bom.api.current_graph_builds import wait_for_current_builds

    in_child = stores._get_graph_store()
    assert wait_for_current_builds(60)
    child_identity = in_child._current_id("default")
    assert child_identity in rebuilt_in_child, "the refresh did not run in the rebuild child"

    monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_ISOLATION", "thread")
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path / "other-state"))
    in_process = CurrentGraphStore(SQLiteGraphStore(os.environ["AGENT_BOM_GRAPH_DB"]), sqlite_estate)
    process_identity = in_process._current_id("default")
    assert child_identity == process_identity, "the same evidence must name the same projection"
    assert _projection_contents(in_child, child_identity) == _projection_contents(in_process, process_identity)


def _generated_push(key: str) -> dict:
    from scripts.generate_graph_benchmark_estate import generate_estate

    report, _summary = generate_estate(agents=12, seed=7, vulnerable_package_rate=0.3)
    report = {name: value for name, value in report.items() if name in {"agents", "blast_radius", "summary"}}
    return {**report, "source_id": "laptop-a", "idempotency_key": key}


def _snapshot_rows(graph_db: str, scan_id: str) -> dict[str, list[tuple]]:
    """Every persisted row of the snapshot's indexes, with the snapshot's own identifiers normalised."""
    import json
    import sqlite3

    volatile = {"scan_id", "snapshot_generation", "computed_at"}
    conn = sqlite3.connect(graph_db)
    try:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'graph_drill%'")]
        rows: dict[str, list[tuple]] = {}
        for table in ["graph_attack_paths", *sorted(tables)]:
            columns = [row[1] for row in conn.execute(f"PRAGMA table_info({table})") if row[1] not in volatile]
            select = ", ".join(columns)
            found = conn.execute(f"SELECT {select} FROM {table} WHERE scan_id = ? ORDER BY {select}", (scan_id,)).fetchall()  # noqa: S608
            rows[table] = [tuple(str(value).replace(scan_id, "<scan>") for value in row) for row in found]
        snapshot = conn.execute(
            "SELECT path_facet_counts, relationship_counts, analysis_status, node_count, edge_count FROM graph_snapshots WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        status = json.loads(snapshot[2] or "{}")
        rows["graph_snapshots"] = [(snapshot[0], snapshot[1], json.dumps(status.get("paths"), sort_keys=True), snapshot[3], snapshot[4])]
        return rows
    finally:
        conn.close()


def _push_and_read(tmp_path, monkeypatch, mode: str) -> dict[str, list[tuple]]:  # noqa: ANN001
    estate = tmp_path / mode
    estate.mkdir()
    jobs_db, graph_db = estate / "jobs.db", estate / "graph.db"
    monkeypatch.setenv("AGENT_BOM_DB", str(jobs_db))
    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(graph_db))
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(estate / "state"))
    if mode == "thread":
        monkeypatch.setenv("AGENT_BOM_PUSH_INGEST_ISOLATION", "thread")
    else:
        monkeypatch.delenv("AGENT_BOM_PUSH_INGEST_ISOLATION", raising=False)
    jobs = SQLiteJobStore(str(jobs_db))
    set_job_store(jobs)
    stores._graph_store = SQLiteGraphStore(graph_db)
    reset_local_dispatches_for_tests()
    push_ingest_process.shutdown_pool()
    client = TestClient(app, raise_server_exceptions=False)
    receipt = client.post("/v1/results/push", json=_generated_push(f"same-{mode}"), headers=ASYNC).json()
    assert _wait_status(client, receipt["status_url"], {"stored", "failed"}) == "stored"
    if mode == "process":
        assert push_ingest_process.pool_workers()["pids"], "the push must have been built in a child"
    job = jobs.get(receipt["job_id"], tenant_id="default")
    return _snapshot_rows(str(graph_db), str(job.result.get("scan_id") or job.job_id))


def test_a_child_build_writes_the_same_snapshot_indexes_as_an_in_process_build(sqlite_estate, tmp_path, monkeypatch) -> None:
    """Path rows (queue facets, KEV, fix-first order and bindings), drill scopes and snapshot facts match row for row."""
    from agent_bom import config

    # Children are fresh interpreters: the smaller drill budget reaches them through the environment.
    monkeypatch.setenv("AGENT_BOM_GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", "8")
    monkeypatch.setattr(config, "GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", 8)
    in_child = _push_and_read(tmp_path, monkeypatch, "process")
    in_process = _push_and_read(tmp_path, monkeypatch, "thread")
    assert in_child["graph_attack_paths"], "the push must store attack paths"
    assert any(in_child[name] for name in in_child if name.startswith("graph_drill")), "the push must store drill scopes"
    assert in_child == in_process


def test_importing_the_child_set_up_changes_nothing_in_this_process() -> None:
    """Only a pool child runs the set-up; a process that merely imports the module keeps its hooks, env and threads."""
    import importlib
    import threading

    from agent_bom.api import graph_commit_hooks

    importlib.import_module("agent_bom.api.graph_rollup_prewarm")
    hooks, env = dict(graph_commit_hooks._HOOKS), os.environ.get("AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK")
    importlib.reload(importlib.import_module("agent_bom.api.push_ingest_child"))
    assert graph_commit_hooks._HOOKS == hooks and hooks
    assert os.environ.get("AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK") == env
    assert not any(thread.name == "push-ingest-parent-watch" for thread in threading.enumerate())


def test_a_child_whose_api_died_before_it_finished_starting_exits(tmp_path) -> None:
    """The child watches the pid the API handed it, so dying during the child's import still ends the child."""
    import subprocess
    import sys

    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    # A pid that is not this process's parent stands in for an API that died before ``initialize`` ran.
    script = "import time\nfrom agent_bom.api import push_ingest_child\npush_ingest_child.initialize(1 << 22)\ntime.sleep(120)\n"
    child = subprocess.Popen([sys.executable, "-c", script], env=env, cwd=tmp_path)
    try:
        assert child.wait(90) == 0
    finally:
        if child.poll() is None:
            child.kill()


def test_the_pool_hands_its_children_the_api_pid(monkeypatch) -> None:
    from agent_bom.api import push_ingest_process

    seen: dict = {}

    class Recording:
        def __init__(self, name, **kwargs):
            seen.update(kwargs)

        def submit(self, *args, **kwargs):
            return None

    monkeypatch.setattr(push_ingest_process, "_CountingPool", Recording)
    monkeypatch.setattr(push_ingest_process, "share_writer_lock_across_processes", lambda: None)
    monkeypatch.setattr(push_ingest_process, "_pools", {})
    monkeypatch.setattr(push_ingest_process, "_tasks", {})
    monkeypatch.setattr(push_ingest_process, "_warming", [])
    push_ingest_process._start_pool("probe", 1)
    assert seen["initargs"] == (os.getpid(),)
