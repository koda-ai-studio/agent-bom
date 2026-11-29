"""The SQLite walk reads edges for a batch of queued nodes per query, with the per-node answer.

A blast-radius walk from a hub visits thousands of nodes. Reading each
node's edges with its own query made the walk cost one round trip per visited
node, which dominated impact reads on a connected estate. The walk now reads
the edges of up to a batch of queued nodes in one index-anchored query and
hands each node exactly the rows its own query returned, in the same order.

The differential guard below re-runs the former one-query-per-node walk as a
reference and requires identical visited sets, depths, parents, discovery
order, traversed edges and truncation flags across directions, filters,
depths and budgets.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType

pytestmark = pytest.mark.graph_contract("warn")

_RELS = (RelationshipType.USES, RelationshipType.DEPENDS_ON, RelationshipType.INVOKED, RelationshipType.CAN_ACCESS)


def _fan_graph(*, scan_id: str, leaves: int) -> UnifiedGraph:
    graph = UnifiedGraph(scan_id=scan_id, tenant_id="default")
    graph.add_node(UnifiedNode(id="hub", entity_type=EntityType.PACKAGE, label="hub"))
    for index in range(leaves):
        mid, leaf = f"m{index}", f"l{index}"
        graph.add_node(UnifiedNode(id=mid, entity_type=EntityType.SERVER, label=mid))
        graph.add_node(UnifiedNode(id=leaf, entity_type=EntityType.AGENT, label=leaf))
        graph.add_edge(UnifiedEdge(source=mid, target="hub", relationship=RelationshipType.DEPENDS_ON))
        graph.add_edge(UnifiedEdge(source=leaf, target=mid, relationship=RelationshipType.USES))
    return graph


def _tangled(*, scan_id: str, nodes: int, edges: int, seed: int) -> UnifiedGraph:
    rng = random.Random(seed)
    graph = UnifiedGraph(scan_id=scan_id, tenant_id="default")
    for index in range(nodes):
        graph.add_node(UnifiedNode(id=f"n{index}", entity_type=EntityType.AGENT, label=f"n{index}"))
    for _ in range(edges):
        source, target = f"n{rng.randrange(nodes)}", f"n{rng.randrange(nodes)}"
        graph.add_edge(
            UnifiedEdge(
                source=source,
                target=target,
                relationship=rng.choice(_RELS),
                traversable=rng.random() < 0.7,
                direction="bidirectional" if rng.random() < 0.2 else "directed",
            )
        )
    return graph


def _per_node_reference(store: SQLiteGraphStore, conn: Any, *, tenant_id: str, scan_id: str, roots: list[str], **opts: Any) -> tuple:
    """The walk as it was: one frontier query per dequeued node."""
    direction, max_depth, max_nodes, max_edges = opts["direction"], opts["max_depth"], opts["max_nodes"], opts["max_edges"]
    filters = {key: opts[key] for key in ("traversable_only", "relationship_types", "static_only", "dynamic_only")}
    existing = {node.id for node in store.nodes_by_ids(tenant_id=tenant_id, scan_id=scan_id, node_ids=set(roots))}
    visited: set[str] = set()
    depth_by_node: dict[str, int] = {}
    edges: dict[tuple[str, str, str], Any] = {}
    parents: dict[str, str] = {}
    order: list[str] = []
    truncated = depth_limited = False
    edge_count = 0

    def step(node_id: str, edge: Any) -> list[str]:
        found: list[str] = []
        if direction in {"forward", "both"}:
            if edge.source == node_id:
                found.append(edge.target)
            elif edge.is_bidirectional and edge.target == node_id:
                found.append(edge.source)
        if direction in {"reverse", "both"}:
            if edge.target == node_id:
                found.append(edge.source)
            elif edge.is_bidirectional and edge.source == node_id:
                found.append(edge.target)
        return found

    def rows(node_id: str) -> list[Any]:
        return store._filtered_edge_rows(conn, tenant_id=tenant_id, scan_id=scan_id, frontier={node_id}, **filters)

    queue: list[tuple[str, int]] = []
    for root in roots:
        if root in existing:
            queue.append((root, 0))
            depth_by_node[root] = 0
            if opts["include_roots"]:
                visited.add(root)
    index = 0
    while index < len(queue):
        current, depth = queue[index]
        index += 1
        if depth >= max_depth:
            if not depth_limited and any(n not in visited for row in rows(current) for n in step(current, store._edge_from_row(row))):
                depth_limited = True
            continue
        for row in rows(current):
            edge = store._edge_from_row(row)
            candidates = step(current, edge)
            if not candidates:
                continue
            edge_count += 1
            if edge_count > max_edges:
                truncated = True
                break
            rel = edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)
            edges.setdefault((edge.source, edge.target, rel), edge)
            for neighbor in candidates:
                if neighbor in visited:
                    continue
                if len(visited) >= max_nodes:
                    truncated = True
                    continue
                visited.add(neighbor)
                depth_by_node[neighbor] = depth + 1
                parents.setdefault(neighbor, current)
                order.append(neighbor)
                queue.append((neighbor, depth + 1))
        if truncated and edge_count > max_edges:
            break
    if opts["include_roots"]:
        visited.update(existing)
    return visited, depth_by_node, sorted(edges), parents, order, truncated, depth_limited


def _walk(store: SQLiteGraphStore, *, scan_id: str, roots: list[str], reference: bool, **opts: Any) -> tuple:
    conn = store._open_ro_conn()
    assert conn is not None
    try:
        if reference:
            return _per_node_reference(store, conn, tenant_id="default", scan_id=scan_id, roots=roots, **opts)
        _scan, _created, visited, depths, edges, parents, order, truncated, depth_limited = store._walk_graph(
            conn, tenant_id="default", scan_id=scan_id, roots=roots, deadline_monotonic=None, **opts
        )
        return visited, depths, sorted(edges), parents, order, truncated, depth_limited
    finally:
        conn.close()


_CASES = [
    {"direction": direction, "max_depth": depth, "max_nodes": nodes, "max_edges": edges, "traversable_only": trav}
    for direction in ("forward", "reverse", "both")
    for depth, nodes, edges, trav in ((1, 5000, 25_000, False), (3, 5000, 25_000, True), (6, 40, 25_000, False), (10, 5000, 60, False))
]


@pytest.mark.parametrize("case", _CASES, ids=lambda case: "-".join(str(value) for value in case.values()))
@pytest.mark.parametrize("filters", ["all", "static", "dynamic", "typed"])
def test_batched_walk_matches_the_per_node_walk(tmp_path, case, filters):
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_tangled(scan_id="main", nodes=180, edges=900, seed=7))
    opts = {
        **case,
        "relationship_types": {RelationshipType.USES, RelationshipType.INVOKED} if filters == "typed" else None,
        "static_only": filters == "static",
        "dynamic_only": filters == "dynamic",
        "include_roots": True,
    }
    roots = ["n0", "n3", "n3", "missing"]
    assert _walk(store, scan_id="main", roots=roots, reference=False, **opts) == _walk(
        store, scan_id="main", roots=roots, reference=True, **opts
    )


def test_hub_impact_reads_edges_per_batch_not_per_node(tmp_path, monkeypatch):
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_fan_graph(scan_id="fan", leaves=1200))
    calls = 0
    original = store._filtered_edge_rows

    def counting(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(store, "_filtered_edge_rows", counting)
    impact = store.impact_of(tenant_id="default", scan_id="fan", node_id="hub", max_depth=4)

    assert impact is not None
    assert impact["affected_count"] == 2400
    # 2,401 visited nodes over three levels: a handful of batched reads, not one per node.
    assert calls <= 12, calls
