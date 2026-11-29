"""Graph writers queue before opening connections; failed producers roll back."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path
from threading import Event

import pytest

from agent_bom.db import graph_store


def test_competing_graph_opens_wait_before_schema_initialization(monkeypatch, tmp_path):
    path = tmp_path / "graph.db"
    with graph_store.open_graph_db(path):
        pass
    entered, release, contender_started, second_init = Event(), Event(), Event(), Event()
    original = graph_store._init_db

    def initialize(conn, **kwargs):
        if any(name == "main" and Path(filename) == path for _, name, filename in conn.execute("PRAGMA database_list")):
            second_init.set()
        return original(conn, **kwargs)

    def owner():
        with graph_store.open_graph_db(path):
            entered.set()
            assert release.wait(5)

    def contender():
        contender_started.set()
        with graph_store.open_graph_db(path):
            return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(owner)
        assert entered.wait(5)
        monkeypatch.setattr(graph_store, "_init_db", initialize)
        # An unrelated background graph can initialize while this path is owned.
        with graph_store.open_graph_db(tmp_path / "unrelated.db"):
            pass
        second = pool.submit(contender)
        assert contender_started.wait(5)
        try:
            with pytest.raises(TimeoutError):
                second.result(timeout=0.1)
            assert not second_init.is_set()
        finally:
            release.set()
        first.result(timeout=5)
        assert second.result(timeout=5)
        assert second_init.is_set()


def test_fifo_waiters_precede_owner_reentry():
    from agent_bom.db.graph_write_admission import _WriterQueue

    queue = _WriterQueue()
    order = []

    def enter(number):
        with queue.enter(3):
            order.append(number)

    def await_waiters(count):
        import time

        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            with queue.condition:
                if len(queue.waiters) == count:
                    return
            Event().wait(0.001)
        pytest.fail("Writer did not enter the queue")

    with ThreadPoolExecutor(max_workers=3) as pool:
        with queue.enter(3):
            one = pool.submit(enter, 1)
            await_waiters(1)
            two = pool.submit(enter, 2)
            await_waiters(2)
            three = pool.submit(enter, 3)
            await_waiters(3)
        enter(4)
        for future in (one, two, three):
            future.result(timeout=3)
    assert order == [1, 2, 3, 4]


def test_timeout_removes_waiter_and_preserves_sqlite_diagnostics():
    import sqlite3

    from agent_bom.db.graph_write_admission import _WriterQueue

    queue = _WriterQueue()

    def timed_out():
        with queue.enter(0.01):
            pytest.fail("Writer entered while owned")

    with ThreadPoolExecutor(max_workers=1) as pool:
        with queue.enter(3):
            with pytest.raises(sqlite3.OperationalError) as error:
                pool.submit(timed_out).result(timeout=3)
            assert error.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
            assert error.value.sqlite_errorname == "SQLITE_BUSY"
            assert not queue.waiters
        with queue.enter(0):
            assert queue.depth == 1


def test_failed_nested_owner_releases_admission(tmp_path):
    from agent_bom.db.graph_write_admission import graph_writer_admission

    path = tmp_path / "graph.db"

    def failing_nested_owner():
        with graph_writer_admission(path), graph_writer_admission(path):
            raise RuntimeError("producer failed")

    with pytest.raises(RuntimeError):
        failing_nested_owner()

    def next_writer():
        with graph_writer_admission(path, timeout=0.1):
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(next_writer).result(timeout=3)


def test_other_databases_and_initialized_readers_are_not_queued(tmp_path):
    from agent_bom.api.graph_store import SQLiteGraphStore

    path = tmp_path / "graph.db"
    store = SQLiteGraphStore(path)
    with graph_store.open_graph_db(path):
        pass
    # Establish read schema before holding a write transaction.
    assert store.list_presets(tenant_id="a") == []

    def read_and_write_other_file():
        assert store.list_presets(tenant_id="a") == []
        with graph_store.open_graph_db(tmp_path / "other.db"):
            pass
        return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with graph_store.open_graph_db(path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            assert pool.submit(read_and_write_other_file).result(timeout=3)


def test_api_mutations_wait_before_opening_connections(monkeypatch, tmp_path):
    from agent_bom.api.graph_store import SQLiteGraphStore
    from agent_bom.db.graph_write_admission import graph_writer_admission

    store = SQLiteGraphStore(tmp_path / "graph.db")
    started, opened = Event(), Event()
    original = store._open_rw_conn

    def open_connection():
        opened.set()
        return original()

    monkeypatch.setattr(store, "_open_rw_conn", open_connection)

    def save():
        started.set()
        store.save_preset(tenant_id="a", name="test", description="", filters={}, created_at="2026-10-01")

    with ThreadPoolExecutor(max_workers=1) as pool:
        with graph_writer_admission(store._db_path):
            future = pool.submit(save)
            assert started.wait(3)
            with pytest.raises(TimeoutError):
                future.result(timeout=0.1)
            assert not opened.is_set()
        future.result(timeout=3)
    assert len(store.list_presets(tenant_id="a")) == 1


def _hold_writer(path, hold_seconds):
    from agent_bom.db.graph_write_admission import graph_writer_admission

    entered = Event()

    def owner():
        with graph_writer_admission(path):
            entered.set()
            Event().wait(hold_seconds)

    return entered, owner


def test_interactive_writer_still_gives_up_after_its_timeout(tmp_path):
    import sqlite3

    from agent_bom.db.graph_write_admission import graph_writer_admission

    path = tmp_path / "graph.db"
    entered, owner = _hold_writer(path, 0.6)
    with ThreadPoolExecutor(max_workers=1) as pool:
        held = pool.submit(owner)
        assert entered.wait(5)
        with pytest.raises(sqlite3.OperationalError, match="admission timed out"):
            with graph_writer_admission(path, timeout=0.1):
                pass
        held.result(timeout=5)


def test_background_writer_patience_outlasts_a_long_queue(tmp_path):
    from agent_bom.db.graph_write_admission import graph_writer_admission, graph_writer_patience

    path = tmp_path / "graph.db"
    entered, owner = _hold_writer(path, 0.6)
    with ThreadPoolExecutor(max_workers=1) as pool:
        held = pool.submit(owner)
        assert entered.wait(5)
        with graph_writer_patience(5.0):
            with graph_writer_admission(path, timeout=0.1):
                admitted = True
        held.result(timeout=5)
    assert admitted


def test_patience_never_shortens_a_writer_timeout_and_is_scoped(tmp_path):
    from agent_bom.db.graph_write_admission import admission_timeout, graph_writer_patience

    assert admission_timeout(10.0) == 10.0
    with graph_writer_patience(0.5):
        assert admission_timeout(10.0) == 10.0
    with graph_writer_patience(600.0):
        assert admission_timeout(10.0) == 600.0
    assert admission_timeout(10.0) == 10.0


def _hold_admission_across_processes(db: str, log: str, hold: float) -> None:
    import os as _os
    import time as _time

    from agent_bom.db.graph_write_admission import graph_writer_admission as _admission

    _os.environ["AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK"] = "1"
    with _admission(db, timeout=30):
        with _admission(db, timeout=30):  # re-entry in the holder never waits on its own file lock
            began = _time.monotonic()
            _time.sleep(hold)
            ended = _time.monotonic()
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(f"{began} {ended}\n")


def test_process_lock_keeps_one_graph_writer_across_processes(tmp_path) -> None:
    """Ingest children set the process lock: their writes never overlap even outside one process's queue."""
    import multiprocessing

    db, log = str(tmp_path / "graph.db"), str(tmp_path / "held.log")
    context = multiprocessing.get_context("spawn")
    workers = [context.Process(target=_hold_admission_across_processes, args=(db, log, 0.4)) for _ in range(3)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
        assert worker.exitcode == 0
    spans = sorted(tuple(map(float, line.split())) for line in Path(log).read_text(encoding="utf-8").splitlines())
    assert len(spans) == 3
    assert all(later[0] >= earlier[1] for earlier, later in zip(spans, spans[1:]))
