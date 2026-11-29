"""The full-text node search index is searched for legacy blank tenants once per database.

``WHERE tenant_id = ''`` on the FTS5 ``graph_node_search`` table cannot use an
index, so it read the whole search index on every process's first graph open
and on every snapshot save (1.7 s cold at 10^6 nodes). Writers since have
always written a tenant, so once a database's search rows are moved to the
default tenant they stay moved: the database records that, in the same
transaction, and later opens skip the scan. Every other table's probe is an
index seek and keeps running each time.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.graph_store_support import _API_GRAPH_TENANT_TABLE_KEYS
from agent_bom.db import graph_store as sqlite_graph_store
from agent_bom.graph import EntityType, UnifiedGraph, UnifiedNode

_SEARCH_INSERT = (
    "INSERT INTO graph_node_search (tenant_id, scan_id, node_id, entity_type, severity, compliance_tags, data_sources, search_text) "
    "VALUES (?, ?, ?, 'agent', '', '', '', ?)"
)


def _legacy_database(path: Path) -> None:
    """A database written before the marker: blank-tenant search rows and no record of a backfill."""
    store = SQLiteGraphStore(path)
    graph = UnifiedGraph(scan_id="legacy-scan", tenant_id="default")
    graph.add_node(UnifiedNode(id="agent:kept", entity_type=EntityType.AGENT, label="kept"))
    store.save_graph(graph)
    conn = sqlite3.connect(path)
    try:
        conn.execute("DROP TABLE IF EXISTS graph_tenant_backfill")
        # One duplicate of a default row (dropped) and one legacy-only row (moved).
        conn.execute(_SEARCH_INSERT, ("", "legacy-scan", "agent:kept", "kept"))
        conn.execute(_SEARCH_INSERT, ("", "legacy-scan", "agent:legacy", "legacy agent"))
        conn.commit()
    finally:
        conn.close()


def _search_rows(path: Path) -> list[tuple[str, str]]:
    conn = sqlite3.connect(path)
    try:
        return sorted((str(row[0]), str(row[1])) for row in conn.execute("SELECT tenant_id, node_id FROM graph_node_search"))
    finally:
        conn.close()


def _search_scans(conn: sqlite3.Connection) -> list[str]:
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    conn.execute("BEGIN IMMEDIATE")
    sqlite_graph_store._backfill_empty_tenant_ids(conn, _API_GRAPH_TENANT_TABLE_KEYS)
    conn.commit()
    conn.set_trace_callback(None)
    return [sql for sql in statements if "graph_node_search" in sql and "tenant_id = ''" in sql]


def test_legacy_search_rows_are_backfilled_once_then_skipped(tmp_path):
    path = tmp_path / "graph.db"
    _legacy_database(path)

    SQLiteGraphStore(path)._open_rw_conn().close()

    assert _search_rows(path) == [("default", "agent:kept"), ("default", "agent:legacy")]
    conn = sqlite3.connect(path)
    try:
        assert _search_scans(conn) == []
    finally:
        conn.close()


def test_database_without_the_marker_still_scans(tmp_path):
    path = tmp_path / "graph.db"
    _legacy_database(path)
    conn = sqlite3.connect(path)
    try:
        assert _search_scans(conn), "a database with no record of the backfill must be scanned"
        assert _search_scans(conn) == []
    finally:
        conn.close()
    assert ("", "agent:legacy") not in _search_rows(path)


def test_snapshot_saves_on_a_migrated_database_skip_the_search_scan(tmp_path, monkeypatch):
    path = tmp_path / "graph.db"
    store = SQLiteGraphStore(path)
    store.save_graph(UnifiedGraph(scan_id="first", tenant_id="tenant-a"))
    scans: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(lambda sql: scans.append(sql) if "graph_node_search" in sql and "tenant_id = ''" in sql else None)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    graph = UnifiedGraph(scan_id="second", tenant_id="tenant-a")
    graph.add_node(UnifiedNode(id="agent:a", entity_type=EntityType.AGENT, label="a"))
    store.save_graph(graph)
    assert scans == []


def test_concurrent_first_opens_of_a_legacy_database_backfill_it_exactly_once(tmp_path):
    path = tmp_path / "graph.db"
    _legacy_database(path)
    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def first_open() -> None:
        try:
            barrier.wait(5)
            SQLiteGraphStore(path)._open_rw_conn().close()
        except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=first_open) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []
    assert _search_rows(path) == [("default", "agent:kept"), ("default", "agent:legacy")]
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT table_name FROM graph_tenant_backfill").fetchall() == [("graph_node_search",)]
    finally:
        conn.close()
