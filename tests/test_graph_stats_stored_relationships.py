"""snapshot_stats' relationship breakdown is stored at write time; it must equal the live GROUP BY it replaces.

At 10^6 nodes the live breakdown grouped every edge of the snapshot with two
membership lookups each (8-18 s cold), and the attack-path queue's first page
paid it. The stored value counts the same edges: both endpoints are nodes of
the snapshot.
"""

from __future__ import annotations

import sqlite3

import pytest

from agent_bom.api import graph_store_support
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedNode
from tests.test_graph_drill_scopes import SCAN, TENANT, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")


def _estate(tenant: str = TENANT):
    graph = generate_drill_estate(tenant=tenant)
    # Dangling endpoints: never counted, by the live query or the stored breakdown.
    graph.add_edge(UnifiedEdge(source="res-0-0-0", target="ghost", relationship=RelationshipType.USES))
    graph.add_edge(UnifiedEdge(source="ghost-2", target="app-0-0", relationship=RelationshipType.LATERAL_PATH))
    return graph


def _live(store: SQLiteGraphStore, db, **filters):
    """The same read with the stored breakdown removed: the pre-change path."""
    with sqlite3.connect(db) as conn:
        saved = conn.execute("SELECT relationship_counts FROM graph_snapshots WHERE scan_id = ?", (SCAN,)).fetchone()[0]
        conn.execute("UPDATE graph_snapshots SET relationship_counts = NULL WHERE scan_id = ?", (SCAN,))
    graph_store_support._STATS_CACHE.clear()
    try:
        return store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, **filters)
    finally:
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE graph_snapshots SET relationship_counts = ? WHERE scan_id = ?", (saved, SCAN))
        graph_store_support._STATS_CACHE.clear()


@pytest.fixture
def stored(tmp_path):
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(_estate())
    graph_store_support._STATS_CACHE.clear()
    return store, db


def test_the_breakdown_is_stored_and_equals_the_live_group_by(stored):
    store, db = stored
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT relationship_counts FROM graph_snapshots WHERE scan_id = ?", (SCAN,)).fetchone()[0]
    stats = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN)
    assert stats == _live(store, db)
    graph = _estate()
    present = [edge for edge in graph.edges if edge.source in graph.nodes and edge.target in graph.nodes]
    assert sum(stats["relationship_types"].values()) == len(present) == len(graph.edges) - 2


@pytest.mark.parametrize("filters", [{"entity_types": {"cloud_resource", "application"}}, {"min_severity_rank": 3}])
def test_filtered_stats_keep_the_live_breakdown(stored, filters):
    store, db = stored
    assert store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN, **filters) == _live(store, db, **filters)


def test_a_snapshot_written_without_the_breakdown_computes_it_live(tmp_path):
    graph = _estate()
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph_streaming(scan_id=SCAN, tenant_id=TENANT, nodes=iter(list(graph.nodes.values())), edges=iter(list(graph.edges)))
    graph_store_support._STATS_CACHE.clear()
    stats = store.snapshot_stats(tenant_id=TENANT, scan_id=SCAN)
    assert stats["relationship_types"]["contains"] > 0


def test_a_store_created_before_the_column_gains_it_on_open(tmp_path):
    db = tmp_path / "graph.db"
    SQLiteGraphStore(db).save_graph(_estate())
    with sqlite3.connect(db) as conn:
        conn.execute("ALTER TABLE graph_snapshots DROP COLUMN relationship_counts")
    from agent_bom.db.graph_store import open_graph_db

    with open_graph_db(db) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(graph_snapshots)")}
    assert "relationship_counts" in columns


def test_the_attack_path_queue_answers_the_same_with_and_without_the_stored_breakdown(tmp_path):
    from starlette.testclient import TestClient

    from agent_bom.api import stores as api_stores
    from agent_bom.api.server import app
    from agent_bom.api.stores import set_graph_store
    from agent_bom.graph.path_records import AttackPath

    graph = _estate("default")
    graph.add_node(UnifiedNode(id="agent-x", entity_type=EntityType.AGENT, label="agent-x"))
    graph.add_edge(UnifiedEdge(source="agent-x", target="res-0-0-0", relationship=RelationshipType.USES))
    graph.attack_paths = [
        AttackPath(
            source="agent-x",
            target="vuln-0-0-0",
            hops=["agent-x", "res-0-0-0", "vuln-0-0-0"],
            edges=["uses", "contains"],
            composite_risk=7.0,
        )
    ]
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(graph)
    original = api_stores._graph_store
    set_graph_store(store)
    try:
        client = TestClient(app)

        def page():
            graph_store_support._STATS_CACHE.clear()
            response = client.get("/v1/graph/attack-paths", params={"scan_id": SCAN, "limit": 5})
            assert response.status_code == 200, response.text
            return response.json()

        stored_answer = page()
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE graph_snapshots SET relationship_counts = NULL")
        assert page() == stored_answer
        assert stored_answer["stats"]["relationship_types"]
    finally:
        set_graph_store(original)
        graph_store_support._STATS_CACHE.clear()
