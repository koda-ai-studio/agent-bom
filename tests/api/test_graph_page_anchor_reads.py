"""Edgeless ranked nodes on a graph page are anchored in one store read, not one read per node."""

from __future__ import annotations

import asyncio

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.routes.graph_routes import _runtime, page_edges
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode

pytestmark = pytest.mark.graph_contract("warn")


def _hub_graph(tenant: str) -> UnifiedGraph:
    graph = UnifiedGraph(tenant_id=tenant, scan_id="estate")
    for hub in range(6):
        graph.add_node(UnifiedNode(id=f"vuln:hub-{hub}", entity_type=EntityType.VULNERABILITY, label=f"{tenant} hub {hub}"))
        for index in range(30):
            package = f"pkg:lib-{hub}-{index:03}"
            graph.add_node(UnifiedNode(id=package, entity_type=EntityType.PACKAGE, label=package))
            graph.add_edge(UnifiedEdge(source=package, target=f"vuln:hub-{hub}", relationship=RelationshipType.VULNERABLE_TO))
    graph.add_node(UnifiedNode(id="vuln:lonely", entity_type=EntityType.VULNERABILITY, label="no edges"))
    return graph


@pytest.fixture
def store(tmp_path):
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_hub_graph("tenant-a"))
    store.save_graph(_hub_graph("tenant-b"))
    return store


def _key(edge: UnifiedEdge) -> tuple[str, str, str]:
    relationship = edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)
    return edge.source, edge.target, relationship


def test_first_incident_edges_match_one_read_per_node(store):
    nodes = {f"vuln:hub-{hub}" for hub in range(6)} | {"pkg:lib-2-007", "vuln:lonely", "vuln:missing"}
    batched = dict(store.first_incident_edges(tenant_id="tenant-a", scan_id="estate", node_ids=nodes))
    one_by_one = {
        node: store.edges_for_node_ids(tenant_id="tenant-a", scan_id="estate", node_ids={node}, limit=1) for node in sorted(nodes)
    }
    assert {node: _key(edge) for node, edge in batched.items()} == {node: _key(found[0]) for node, found in one_by_one.items() if found}
    assert "vuln:lonely" not in batched and "vuln:missing" not in batched


def test_first_incident_edges_stay_in_the_tenant(store):
    batched = dict(store.first_incident_edges(tenant_id="tenant-b", scan_id="estate", node_ids={"vuln:hub-0"}))
    assert set(batched) == {"vuln:hub-0"}
    assert store.first_incident_edges(tenant_id="tenant-c", scan_id="estate", node_ids={"vuln:hub-0"}) == []


def test_page_anchors_edgeless_nodes_in_two_store_calls(store, monkeypatch):
    calls: list[str] = []

    async def call(fn, /, *args, **kwargs):  # noqa: ANN001, ANN202
        calls.append(getattr(fn, "__name__", "?"))
        return fn(*args, **kwargs)

    monkeypatch.setattr(_runtime, "_graph_store_call", call)
    monkeypatch.setattr(page_edges, "_ANCHOR_BATCH_EDGES_PER_NODE", 1)
    hubs = {f"vuln:hub-{hub}" for hub in range(6)}
    anchors = asyncio.run(page_edges._anchor_edgeless_nodes(store, scan_id="estate", tenant="tenant-a", node_ids=hubs, edges=[]))
    assert {end for edge in anchors for end in (edge.source, edge.target)} >= hubs
    assert calls == ["edges_for_node_ids", "first_incident_edges"]
