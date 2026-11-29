"""The node page's attack-path total and top risk come from the paths status written with the path rows.

``snapshot_path_summary`` counted and maxed every stored path of the snapshot
on each cold ``/v1/graph`` read (447k rows at 10^6 nodes). The paths status
already records the row count; it now records the highest composite risk too,
and both must equal the live aggregate they replace.
"""

from __future__ import annotations

import json
import sqlite3

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph.builder import build_unified_graph_from_report
from agent_bom.graph.snapshot_paths import PATHS_ANALYSIS_KEY
from tests.test_postgres_graph_snapshot_paths import shared_server_estate

SCAN = "summary-scan"


def _store(tmp_path, tenant: str = "tenant-a") -> SQLiteGraphStore:
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(build_unified_graph_from_report(shared_server_estate(agents=20, group_size=10), scan_id=SCAN, tenant_id=tenant))
    return store


def _live(store: SQLiteGraphStore, tenant: str) -> tuple[int, float]:
    with sqlite3.connect(store._db_path) as conn:
        count, top = conn.execute(
            "SELECT COUNT(*), COALESCE(MAX(composite_risk), 0.0) FROM graph_attack_paths WHERE tenant_id = ? AND scan_id = ?",
            (tenant, SCAN),
        ).fetchone()
    return int(count), float(top)


def _traced(store: SQLiteGraphStore, monkeypatch) -> list[str]:
    statements: list[str] = []
    original = store._open_ro_conn

    def traced():
        conn = original()
        if conn is not None:
            conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, "_open_ro_conn", traced)
    return statements


def test_the_summary_is_read_from_the_paths_status(tmp_path, monkeypatch):
    store = _store(tmp_path)
    expected = _live(store, "tenant-a")
    assert expected[0] > 0
    statements = _traced(store, monkeypatch)
    assert store.snapshot_path_summary(tenant_id="tenant-a", scan_id=SCAN) == expected
    assert not any("FROM graph_attack_paths" in statement for statement in statements)


def test_a_status_without_the_top_risk_counts_live(tmp_path):
    store = _store(tmp_path)
    with sqlite3.connect(store._db_path) as conn:
        status = json.loads(conn.execute("SELECT analysis_status FROM graph_snapshots").fetchone()[0])
        status[PATHS_ANALYSIS_KEY]["observed"].pop("max_composite_risk")
        conn.execute("UPDATE graph_snapshots SET analysis_status = ?", (json.dumps(status),))
    assert store.snapshot_path_summary(tenant_id="tenant-a", scan_id=SCAN) == _live(store, "tenant-a")


def test_another_tenant_reads_its_own_summary(tmp_path):
    store = _store(tmp_path)
    store.save_graph(build_unified_graph_from_report(shared_server_estate(agents=4, group_size=2), scan_id=SCAN, tenant_id="tenant-b"))
    assert store.snapshot_path_summary(tenant_id="tenant-b", scan_id=SCAN) == _live(store, "tenant-b")
    assert store.snapshot_path_summary(tenant_id="tenant-a", scan_id=SCAN) == _live(store, "tenant-a")
    assert _live(store, "tenant-a") != _live(store, "tenant-b")
