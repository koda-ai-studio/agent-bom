"""Edgeless ranked nodes on a graph page are anchored in one store read, not one read per node."""

from __future__ import annotations

import asyncio

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.routes.graph_routes import _runtime, page_edges
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode

pytestmark = pytest.mark.graph_contract("warn")


def _hub_graph(tenant: str, scan_id: str = "estate") -> UnifiedGraph:
    graph = UnifiedGraph(tenant_id=tenant, scan_id=scan_id)
    for hub in range(6):
        graph.add_node(UnifiedNode(id=f"vuln:hub-{hub}", entity_type=EntityType.VULNERABILITY, label=f"{tenant} hub {hub}"))
        for index in range(30):
            package = f"pkg:lib-{hub}-{index:03}"
            graph.add_node(UnifiedNode(id=package, entity_type=EntityType.PACKAGE, label=package))
            graph.add_edge(
                UnifiedEdge(
                    source=package,
                    target=f"vuln:hub-{hub}",
                    relationship=RelationshipType.VULNERABLE_TO,
                    evidence={"scope": [tenant, scan_id]},
                )
            )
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
    store.save_graph(_hub_graph("tenant-b", "later"))
    batched = dict(store.first_incident_edges(tenant_id="tenant-b", scan_id="estate", node_ids={"vuln:hub-0"}))
    assert set(batched) == {"vuln:hub-0"}
    assert batched["vuln:hub-0"].evidence["scope"] == ["tenant-b", "estate"]
    assert store.first_incident_edges(tenant_id="tenant-c", scan_id="estate", node_ids={"vuln:hub-0"}) == []


def test_page_anchors_edgeless_nodes_in_one_store_call(store, monkeypatch):
    calls: list[str] = []

    async def call(fn, /, *args, **kwargs):  # noqa: ANN001, ANN202
        calls.append(getattr(fn, "__name__", "?"))
        return fn(*args, **kwargs)

    monkeypatch.setattr(_runtime, "_graph_store_call", call)
    hubs = {f"vuln:hub-{hub}" for hub in range(6)}
    anchors = asyncio.run(page_edges._anchor_edgeless_nodes(store, scan_id="estate", tenant="tenant-a", node_ids=hubs, edges=[]))
    assert {end for edge in anchors for end in (edge.source, edge.target)} >= hubs
    assert calls == ["first_incident_edges"]


@pytest.mark.parametrize("native", [True, False])
def test_shared_anchor_is_returned_once(store, native, monkeypatch):
    if not native:
        monkeypatch.setattr(store, "first_incident_edges", None)
    nodes = {"vuln:hub-0", "pkg:lib-0-000", "vuln:lonely"}
    edges = asyncio.run(page_edges._anchor_edgeless_nodes(store, scan_id="estate", tenant="tenant-a", node_ids=nodes, edges=[]))
    assert [(edge.source, edge.target) for edge in edges] == [("pkg:lib-0-000", "vuln:hub-0")]


def _crowded_graph(tenant: str) -> UnifiedGraph:
    graph = UnifiedGraph(tenant_id=tenant, scan_id="crowded")
    for index in range(80):
        hub = f"agent:{index:03}"
        graph.add_node(UnifiedNode(id=hub, entity_type=EntityType.AGENT, label=hub, risk_score=95))
        for n in range(1100 if index < 2 else 1):
            server = f"server:{index:03}-{n:04}"
            graph.add_node(UnifiedNode(id=server, entity_type=EntityType.SERVER, label=server))
            graph.add_edge(UnifiedEdge(source=hub, target=server, relationship=RelationshipType.USES, evidence={"scope": tenant}))
    return graph


def test_crowded_canvas_keeps_every_ranked_agent_connected(store, monkeypatch):
    from fastapi.testclient import TestClient

    from agent_bom.api import stores
    from agent_bom.api.server import app
    from tests.auth_helpers import disable_trusted_proxy_env, enable_trusted_proxy_env, proxy_headers

    store.save_graph(_crowded_graph("tenant-a"))
    monkeypatch.setattr(stores, "_graph_store", store)
    enable_trusted_proxy_env()
    try:
        with TestClient(app, headers=proxy_headers(tenant="tenant-a")) as client:
            response = client.get("/v1/graph", params={"view": "canvas", "scan_id": "crowded", "limit": 80})
            assert response.status_code == 200
            page = response.json()
    finally:
        disable_trusted_proxy_env()
    ranked = {node["id"] for node in page["nodes"] if not node.get("context")}
    assert ranked == {f"agent:{index:03}" for index in range(80)}
    assert {edge["source"] for edge in page["edges"]} == ranked
    assert {edge["target"] for edge in page["edges"]} <= {node["id"] for node in page["nodes"]}
    assert all(edge["source"] in ranked and edge["evidence"]["scope"] == "tenant-a" for edge in page["edges"])
    assert len({edge["id"] for edge in page["edges"]}) == page["completeness"]["edge_returned"] == 1000
    assert page["completeness"]["edges_truncated"] is True
    assert page["completeness"]["complete"] is False


def test_sqlite_one_edge_statement_for_the_entire_anchor_set(store, monkeypatch):
    original = store._open_ro_conn
    statements = []

    def traced():
        conn = original()
        conn.set_trace_callback(lambda query: statements.append(1) if "from graph_edges" in query.lower() else None)
        return conn

    monkeypatch.setattr(store, "_open_ro_conn", traced)
    nodes = {f"vuln:hub-{i}" for i in range(6)} | {"pkg:lib-0-000", "vuln:lonely"}
    found = store.first_incident_edges(tenant_id="tenant-a", scan_id="estate", node_ids=nodes)
    assert len(found) == 7
    assert len(statements) == 1
