"""Impact depth reads the longest stored path ending at a node through an index on the path target."""

from __future__ import annotations

import sqlite3

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.postgres_graph_schema import _GRAPH_TABLES_MIGRATION_DDL
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType

pytestmark = pytest.mark.graph_contract("warn")

_LONGEST = "SELECT MAX(hop_count) FROM graph_attack_paths WHERE tenant_id = ? AND scan_id = ? AND target_node = ?"


def _graph() -> UnifiedGraph:
    graph = UnifiedGraph(scan_id="s", tenant_id="t")
    graph.add_node(UnifiedNode(id="agent:a", entity_type=EntityType.AGENT, label="a"))
    graph.add_node(UnifiedNode(id="pkg:p", entity_type=EntityType.PACKAGE, label="p"))
    graph.add_node(UnifiedNode(id="vuln:CVE-1", entity_type=EntityType.VULNERABILITY, label="CVE-1", severity="critical"))
    graph.add_edge(UnifiedEdge(source="agent:a", target="pkg:p", relationship=RelationshipType.DEPENDS_ON))
    graph.add_edge(UnifiedEdge(source="pkg:p", target="vuln:CVE-1", relationship=RelationshipType.VULNERABLE_TO))
    return graph


def _plan(path) -> str:
    conn = sqlite3.connect(path)
    try:
        return " ".join(str(row[3]) for row in conn.execute(f"EXPLAIN QUERY PLAN {_LONGEST}", ("t", "s", "vuln:CVE-1")))
    finally:
        conn.close()


def test_longest_path_to_seeks_the_target_index(tmp_path):
    path = tmp_path / "graph.db"
    store = SQLiteGraphStore(path)
    store.save_graph(_graph())
    assert "idx_gap_target" in _plan(path)
    assert store.longest_path_to(tenant_id="t", scan_id="s", node_id="vuln:CVE-1") >= 0


def test_existing_sqlite_store_gains_the_target_index(tmp_path):
    path = tmp_path / "graph.db"
    SQLiteGraphStore(path).save_graph(_graph())
    conn = sqlite3.connect(path)
    conn.execute("DROP INDEX idx_gap_target")
    conn.commit()
    conn.close()
    assert "idx_gap_target" not in _plan(path)
    SQLiteGraphStore(path).save_graph(_graph())
    assert "idx_gap_target" in _plan(path)


def test_postgres_declares_the_target_index():
    declared = "graph_attack_paths(tenant_id, scan_id, target_node"
    statements = [statement for statement in _GRAPH_TABLES_MIGRATION_DDL if declared in statement]
    assert statements and "hop_count" in statements[0]
