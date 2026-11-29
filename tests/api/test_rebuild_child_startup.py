"""The current-estate rebuild child starts with the API where rebuilds run in it.

Before, it started with the process's first push; a process whose first
rebuild came before any push (a restart, a tenant past the prewarm cap, a
cold read) paid the interpreter start inside that rebuild, on a read's wait.
"""

from __future__ import annotations

import threading
import time

from agent_bom.api import current_graph_materialize, push_ingest_process, rebuild_child_warm


def _rebuild_pids() -> list[int]:
    return list(push_ingest_process.pool_workers()["pools"].get(push_ingest_process.REBUILD_POOL, []))


def test_warm_starts_one_rebuild_child_only_where_rebuilds_run_in_children(monkeypatch):
    push_ingest_process.shutdown_pool()
    try:
        monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: False)
        assert current_graph_materialize.warm_rebuild_child() is False
        assert _rebuild_pids() == []

        monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: True)
        assert current_graph_materialize.warm_rebuild_child() is True
        deadline = time.monotonic() + 30
        while not _rebuild_pids() and time.monotonic() < deadline:
            time.sleep(0.05)
        started = _rebuild_pids()
        assert len(started) == 1
        assert current_graph_materialize.warm_rebuild_child() is True
        assert _rebuild_pids() == started, "a second warm-up must not start another child"
    finally:
        push_ingest_process.shutdown_pool()


def test_start_up_warms_the_child_only_with_a_completed_scan(monkeypatch):
    from agent_bom.api.store import InMemoryJobStore
    from tests.api.test_scan_job_sla_history import job

    warmed = []

    def warm() -> bool:
        warmed.append(True)
        return True

    monkeypatch.setattr(current_graph_materialize, "warm_rebuild_child", warm)
    jobs = InMemoryJobStore()
    assert rebuild_child_warm.warm_rebuild_child_for_stored_scans(jobs) is False
    assert warmed == []
    jobs.put(job(9, tenant="tenant-a", target="repo-a", findings=[]))
    assert rebuild_child_warm.warm_rebuild_child_for_stored_scans(jobs) is True
    assert warmed == [True]


def test_api_start_up_warms_the_rebuild_child_even_with_prewarm_off(monkeypatch):
    from fastapi.testclient import TestClient

    from agent_bom.api import server
    from agent_bom.api.store import InMemoryJobStore

    warmed = threading.Event()
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_PREWARM", "0")

    def warm(_jobs: object = None) -> bool:
        warmed.set()
        return False

    monkeypatch.setattr(rebuild_child_warm, "warm_rebuild_child_for_stored_scans", warm)
    monkeypatch.setattr(server, "_get_store", lambda: InMemoryJobStore())
    with TestClient(server.app):
        assert warmed.wait(10)


def test_a_failed_warm_up_never_fails_start_up(monkeypatch):
    from agent_bom.api.store import InMemoryJobStore
    from tests.api.test_scan_job_sla_history import job

    def broken() -> bool:
        raise OSError("cannot spawn")

    monkeypatch.setattr(current_graph_materialize, "warm_rebuild_child", broken)
    jobs = InMemoryJobStore()
    jobs.put(job(9, tenant="tenant-a", target="repo-a", findings=[]))
    assert rebuild_child_warm.warm_rebuild_child_for_stored_scans(jobs) is False
