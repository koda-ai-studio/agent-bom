"""Current-estate promotion never makes new readers queue, and tenants never wait on each other."""

from __future__ import annotations

import threading
import time

from agent_bom.api.current_graph_lock import ProjectionLock


def _hold_shared(lock: ProjectionLock, held: threading.Event, release: threading.Event) -> threading.Thread:
    def run() -> None:
        with lock.shared():
            held.set()
            release.wait(10)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert held.wait(5)
    return thread


def test_a_waiting_promotion_lets_new_readers_in():
    lock = ProjectionLock()
    held, release = threading.Event(), threading.Event()
    reader = _hold_shared(lock, held, release)
    outcome: list[bool] = []

    def promote() -> None:
        with lock.exclusive_when_idle(5) as exclusive:
            outcome.append(exclusive)

    promoter = threading.Thread(target=promote, daemon=True)
    promoter.start()
    time.sleep(0.1)
    entered = threading.Event()

    def newcomer() -> None:
        with lock.shared():
            entered.set()

    threading.Thread(target=newcomer, daemon=True).start()
    assert entered.wait(1), "a new reader queued behind a pending promotion"
    release.set()
    reader.join(5)
    promoter.join(5)
    assert outcome == [True]


def test_a_promotion_gives_up_on_readers_that_never_drain():
    lock = ProjectionLock()
    held, release = threading.Event(), threading.Event()
    reader = _hold_shared(lock, held, release)
    began = time.monotonic()
    with lock.exclusive_when_idle(0.2) as exclusive:
        assert exclusive is False
    assert time.monotonic() - began < 2
    release.set()
    reader.join(5)


def test_an_idle_lock_is_taken_and_excludes_readers():
    lock = ProjectionLock()
    with lock.exclusive_when_idle(1) as exclusive:
        assert exclusive is True
        entered = threading.Event()

        def reader() -> None:
            with lock.shared():
                entered.set()

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        assert not entered.wait(0.2)
    assert entered.wait(5)
    thread.join(5)


def test_a_reader_mid_read_does_not_escalate():
    lock = ProjectionLock()
    with lock.shared():
        with lock.exclusive_when_idle(1) as exclusive:
            assert exclusive is False


def test_tenants_get_their_own_projection_locks(tmp_path, monkeypatch):
    from agent_bom.api.current_graph import CurrentGraphStore
    from agent_bom.api.graph_store import SQLiteGraphStore
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path / "state"))
    store = CurrentGraphStore(SQLiteGraphStore(tmp_path / "graph.db"), SQLiteJobStore(str(tmp_path / "jobs.db")))
    assert store._lock_for("tenant-a") is store._lock_for("tenant-a")
    with store._lock_for("tenant-a").exclusive():
        entered = threading.Event()

        def other_tenant() -> None:
            with store._lock_for("tenant-b").shared():
                entered.set()

        threading.Thread(target=other_tenant, daemon=True).start()
        assert entered.wait(1), "tenant-b waited on tenant-a's promotion"
