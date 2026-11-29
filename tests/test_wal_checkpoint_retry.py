"""A checkpoint a reader blocked is retried, so a quiet database does not keep a large WAL."""

from __future__ import annotations

import os
import sqlite3
import time

from agent_bom.db import wal_checkpoint_retry


def _wal_size(path) -> int:  # noqa: ANN001
    wal = f"{path}-wal"
    return os.path.getsize(wal) if os.path.exists(wal) else 0


def test_a_save_blocked_by_a_reader_truncates_its_log_once_the_reader_leaves(tmp_path, monkeypatch):
    from agent_bom.api.graph_store import SQLiteGraphStore
    from agent_bom.graph import EntityType, UnifiedGraph, UnifiedNode

    monkeypatch.setattr(wal_checkpoint_retry, "RETRY_SECONDS", 0.05)
    path = tmp_path / "graph.db"
    store = SQLiteGraphStore(path)
    graph = UnifiedGraph(tenant_id="tenant-a", scan_id="first")
    graph.add_node(UnifiedNode(id="agent:a", entity_type=EntityType.AGENT, label="a"))
    store.save_graph(graph)
    # A long-lived idle connection, as the API keeps: closing the last one would checkpoint by itself.
    idle = sqlite3.connect(path)
    idle.execute("SELECT 1 FROM graph_nodes LIMIT 1").fetchone()
    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM graph_nodes").fetchone()
    bigger = UnifiedGraph(tenant_id="tenant-a", scan_id="second")
    for index in range(2000):
        bigger.add_node(UnifiedNode(id=f"pkg:{index}", entity_type=EntityType.PACKAGE, label="x" * 200))
    store.save_graph(bigger)
    assert _wal_size(path) > 0, "the reader should have pinned the log"
    reader.rollback()
    reader.close()
    deadline = time.monotonic() + 10
    while _wal_size(path) and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        assert _wal_size(path) == 0
    finally:
        idle.close()


def test_a_retry_gives_up_after_its_window(tmp_path, monkeypatch):
    monkeypatch.setattr(wal_checkpoint_retry, "RETRY_SECONDS", 0.02)
    monkeypatch.setattr(wal_checkpoint_retry, "GIVE_UP_SECONDS", 0.2)
    path = tmp_path / "pinned.db"
    writer = sqlite3.connect(path)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("CREATE TABLE t (v TEXT)")
    writer.commit()
    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM t").fetchone()
    writer.executemany("INSERT INTO t VALUES (?)", [("x" * 500,)] * 500)
    writer.commit()
    wal_checkpoint_retry.retry_checkpoint(path)
    time.sleep(0.6)
    assert str(path.resolve()) not in wal_checkpoint_retry.pending()
    reader.rollback()
    reader.close()
    writer.close()
