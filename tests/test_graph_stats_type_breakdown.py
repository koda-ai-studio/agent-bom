"""Entity-type-filtered snapshot stats come from a breakdown stored at write time; they must equal the live queries.

The graph page asks ``/v1/graph?view=canvas`` with an ``entity_types`` filter,
which skipped every stored count: the live path grouped the filtered nodes
twice and counted every edge of the snapshot with two membership lookups each
(the bulk of a 15 s cold canvas at 10^6 nodes). The stored breakdown counts the
same nodes and edges per entity type, so any type filter is a sum over it.
"""

from __future__ import annotations

import sqlite3

import pytest

from agent_bom.api import graph_store_support
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedNode
from tests.test_graph_drill_scopes import SCAN, TENANT, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")

UI_TYPES = {
    "agent",
    "server",
    "package",
    "external_import",
    "framework",
    "vulnerability",
    "misconfiguration",
    "credential",
    "credential_ref",
    "tool",
    "managed_identity",
    "access_grant",
    "drift_incident",
    "data_store",
    "directory",
    "source_file",
    "config_file",
    "code_module",
    "ci_job",
    "tool_call",
    "blueprint",
}
FILTERS = [
    UI_TYPES,
    {"cloud_resource", "application"},
    {"vulnerability"},
    {"package", "vulnerability", "misconfiguration"},
    {"org"},
    {"blueprint"},
]


def _estate(tenant: str = TENANT):
    graph = generate_drill_estate(tenant=tenant)
    graph.add_edge(UnifiedEdge(source="res-0-0-0", target="ghost", relationship=RelationshipType.USES))
    graph.add_edge(UnifiedEdge(source="ghost-2", target="app-0-0", relationship=RelationshipType.LATERAL_PATH))
    # A VEX-suppressed finding and an unrated one: neither is a severity count, both are nodes of their type.
    graph.add_node(
        UnifiedNode(
            id="vuln-vex",
            entity_type=EntityType.VULNERABILITY,
            label="CVE-2026-9999",
            severity="critical",
            attributes={"vex_status": "not_affected", "vex_source": "operator"},
        )
    )
    graph.add_node(UnifiedNode(id="vuln-unrated", entity_type=EntityType.VULNERABILITY, label="CVE-2026-9998", severity=""))
    graph.add_edge(UnifiedEdge(source="pkg-0-0-0", target="vuln-vex", relationship=RelationshipType.VULNERABLE_TO))
    return graph


def _live(store: SQLiteGraphStore, db, **filters):
    """The same read with the stored breakdown removed: the pre-change path."""
    with sqlite3.connect(db) as conn:
        saved = conn.execute("SELECT stats_breakdown FROM graph_snapshots WHERE scan_id = ?", (SCAN,)).fetchone()[0]
        conn.execute("UPDATE graph_snapshots SET stats_breakdown = NULL WHERE scan_id = ?", (SCAN,))
    graph_store_support._STATS_CACHE.clear()
    try:
        return store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, **filters)
    finally:
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE graph_snapshots SET stats_breakdown = ? WHERE scan_id = ?", (saved, SCAN))
        graph_store_support._STATS_CACHE.clear()


@pytest.fixture
def stored(tmp_path):
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(_estate())
    graph_store_support._STATS_CACHE.clear()
    return store, db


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


def _ordered(stats: dict) -> dict:
    return {key: list(value.items()) if isinstance(value, dict) else value for key, value in stats.items()}


@pytest.mark.parametrize("entity_types", FILTERS, ids=lambda types: ",".join(sorted(types))[:40])
def test_type_filtered_stats_equal_the_live_queries_without_running_them(stored, monkeypatch, entity_types):
    store, db = stored
    expected = _live(store, db, entity_types=set(entity_types))
    statements = _traced(store, monkeypatch)
    stats = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, entity_types=set(entity_types))
    assert _ordered(stats) == _ordered(expected)
    reads = " ".join(statements)
    assert "GROUP BY" not in reads and "EXISTS (SELECT 1 FROM graph_nodes" not in reads


def test_the_breakdown_counts_what_the_filter_selects(stored):
    store, _db = stored
    stats = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, entity_types={"vulnerability"})
    graph = _estate()
    vulns = [node for node in graph.nodes.values() if node.entity_type == EntityType.VULNERABILITY]
    assert stats["total_nodes"] == len(vulns) == stats["node_types"]["vulnerability"]
    # The VEX-suppressed and unrated findings are nodes of the type but not severity counts.
    assert sum(stats["severity_counts"].values()) == len(vulns) - 2
    assert stats["total_edges"] == 0 and stats["relationship_types"] == {}


def test_a_severity_floor_keeps_the_live_queries(stored):
    store, db = stored
    filters = {"entity_types": {"vulnerability", "cloud_resource"}, "min_severity_rank": 3}
    assert store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, **filters) == _live(store, db, **filters)


def test_a_snapshot_written_without_the_breakdown_computes_it_live(tmp_path):
    graph = _estate()
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph_streaming(scan_id=SCAN, tenant_id=TENANT, nodes=iter(list(graph.nodes.values())), edges=iter(list(graph.edges)))
    graph_store_support._STATS_CACHE.clear()
    stats = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, entity_types={"vulnerability"})
    assert stats["node_types"]["vulnerability"] > 0


def test_another_tenants_breakdown_never_answers(tmp_path):
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(_estate())
    other = _estate("tenant-other")
    for node_id in [node_id for node_id in other.nodes if node_id.startswith("vuln-")][:3]:
        other.nodes.pop(node_id)
    store.save_graph(other)
    graph_store_support._STATS_CACHE.clear()
    mine = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, entity_types={"vulnerability"})
    theirs = store.snapshot_stats(tenant_id="tenant-other", scan_id=SCAN, entity_types={"vulnerability"})
    assert theirs["total_nodes"] == mine["total_nodes"] - 3


def test_a_store_created_before_the_column_gains_it_on_open(tmp_path):
    db = tmp_path / "graph.db"
    SQLiteGraphStore(db).save_graph(_estate())
    with sqlite3.connect(db) as conn:
        conn.execute("ALTER TABLE graph_snapshots DROP COLUMN stats_breakdown")
    from agent_bom.db.graph_store import open_graph_db

    with open_graph_db(db) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(graph_snapshots)")}
    assert "stats_breakdown" in columns
