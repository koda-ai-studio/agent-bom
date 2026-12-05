"""Ingest and rebuild children start before they are needed, so no push or rebuild waits on an interpreter start."""

from __future__ import annotations

import os
import time

import pytest
from starlette.testclient import TestClient

from agent_bom.api import push_ingest_process
from agent_bom.api.server import app
from tests.api.test_push_ingest_process import ASYNC, _payload, _wait_status, sqlite_estate  # noqa: F401


@pytest.fixture
def no_pools():
    push_ingest_process.shutdown_pool()
    yield
    push_ingest_process.shutdown_pool()


def test_warming_starts_one_ready_ingest_child_where_isolated(no_pools, monkeypatch) -> None:
    monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: True)
    assert push_ingest_process.ingest_workers() == 2
    assert push_ingest_process.warm_children() is True
    assert push_ingest_process.children_ready(120)
    # One idle child, not one per worker: the second starts when two pushes overlap.
    assert push_ingest_process.spawn_counts() == {"ingest": 1}
    assert len(push_ingest_process.pool_workers()["pools"]["ingest"]) == 1
    assert push_ingest_process.warm_children() is True
    assert push_ingest_process.spawn_counts() == {"ingest": 1}, "a second warm-up starts nothing"


def test_warming_with_rebuilds_due_also_starts_the_rebuild_child(no_pools, monkeypatch) -> None:
    monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: True)
    assert push_ingest_process.warm_children(with_rebuild=True) is True
    assert push_ingest_process.children_ready(120)
    assert push_ingest_process.spawn_counts() == {"ingest": 1, "rebuild": 1}


def test_a_second_ingest_child_starts_only_when_pushes_overlap(no_pools) -> None:
    import threading

    assert push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 2, os.getpid)
    assert push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 2, os.getpid)
    assert push_ingest_process.spawn_counts() == {"ingest": 1}, "sequential pushes reuse the idle child"
    overlap = (push_ingest_process.INGEST_POOL, 2, time.sleep, 3)
    threads = [threading.Thread(target=push_ingest_process.run_in_pool, args=overlap) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert push_ingest_process.spawn_counts() == {"ingest": 2}


def test_thread_mode_starts_no_child(no_pools, monkeypatch) -> None:
    monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: False)
    assert push_ingest_process.warm_children() is False
    assert push_ingest_process.spawn_counts() == {}
    assert push_ingest_process.pool_workers()["pids"] == []


def test_the_first_push_after_start_up_starts_no_child(sqlite_estate) -> None:  # noqa: F811
    assert push_ingest_process.warm_children() is True
    assert push_ingest_process.children_ready(120)
    pids = push_ingest_process.pool_workers()["pools"]["ingest"]
    client = TestClient(app, raise_server_exceptions=False)
    receipt = client.post("/v1/results/push", json=_payload("warm-1"), headers=ASYNC).json()
    assert _wait_status(client, receipt["status_url"], {"stored", "failed"}) == "stored"
    assert push_ingest_process.spawn_counts()["ingest"] == 1
    assert push_ingest_process.pool_workers()["pools"]["ingest"] == pids


def test_a_recycled_pool_starts_its_successor_before_the_old_child_retires(no_pools, monkeypatch) -> None:
    monkeypatch.setenv(push_ingest_process.CHILD_RECYCLE_ENV, "2")
    first = push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 1, os.getpid)
    assert push_ingest_process.spawn_counts() == {"ingest": 1}
    # The task that reaches the recycle count still runs on the old child, and its successor starts with it.
    assert push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 1, os.getpid) == first
    assert push_ingest_process.spawn_counts() == {"ingest": 2}
    assert push_ingest_process.children_ready(120)
    successor = push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 1, os.getpid)
    assert successor != first
    assert push_ingest_process.spawn_counts() == {"ingest": 2}, "the next task found its child already started"


def test_shutdown_stops_retiring_children_too(no_pools, monkeypatch) -> None:
    psutil = pytest.importorskip("psutil")
    monkeypatch.setenv(push_ingest_process.CHILD_RECYCLE_ENV, "1")
    old = push_ingest_process.run_in_pool(push_ingest_process.INGEST_POOL, 1, os.getpid)
    assert push_ingest_process.children_ready(120)
    live = set(push_ingest_process.pool_workers()["pids"]) | {old}
    push_ingest_process.shutdown_pool()
    for pid in live:
        try:
            psutil.Process(pid).wait(30)
        except psutil.NoSuchProcess:
            # The process may already have exited between capturing `live` and waiting on it.
            pass
    assert not any(psutil.pid_exists(pid) and psutil.Process(pid).status() != psutil.STATUS_ZOMBIE for pid in live)
    assert push_ingest_process.spawn_counts() == {}


def test_api_shutdown_stops_the_children(sqlite_estate) -> None:  # noqa: F811
    with TestClient(app):
        # The warm-up runs on a start-up thread; poll for it rather than racing it.
        deadline = time.monotonic() + 30
        while not push_ingest_process.spawn_counts() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert push_ingest_process.spawn_counts(), "start-up warms the children where pushes ingest in them"
        assert push_ingest_process.children_ready(120)
    assert push_ingest_process.pool_workers()["pids"] == []


def test_readiness_waits_for_starting_children_within_its_bound(no_pools, monkeypatch) -> None:
    from agent_bom.api.readiness import evaluate_control_plane_readiness

    monkeypatch.setattr(push_ingest_process, "process_isolation_enabled", lambda: True)
    assert push_ingest_process.warm_children() is True
    # A child imports the API for seconds; a load balancer should not route a push to it meanwhile.
    assert evaluate_control_plane_readiness().reason == "ingest_children_starting"
    monkeypatch.setenv(push_ingest_process.CHILD_READY_ENV, "0")
    assert evaluate_control_plane_readiness().reason != "ingest_children_starting", "the bound caps the wait"
    monkeypatch.delenv(push_ingest_process.CHILD_READY_ENV)
    assert push_ingest_process.children_ready(120)
    assert evaluate_control_plane_readiness().reason != "ingest_children_starting"
