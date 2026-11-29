"""The Postgres walk reads edges for a batch of queued nodes per query, with the per-node answer.

Live tier: needs ``AGENT_BOM_POSTGRES_ADMIN_URL`` and ``AGENT_BOM_POSTGRES_URL``.
The reference below is the former one-query-per-node loop, including its
per-node ``LIMIT max_edges - edge_count + 1`` and the truncation it reports.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_bom.graph.types import RelationshipType
from tests.test_graph_walk_frontier_batching import _fan_graph, _tangled
from tests.test_postgres_migrated_graph_parity import migrated_fresh_database  # noqa: F401
from tests.test_postgres_migrated_graph_parity import pytestmark as pytestmark

pytestmark = [pytestmark, pytest.mark.graph_contract("warn")]


@pytest.fixture(autouse=True)
def _bound_tenant():
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant

    token = set_current_tenant("default")
    yield
    reset_current_tenant(token)


def _per_node_reference(store: Any, conn: Any, *, scan_id: str, roots: list[str], **opts: Any) -> tuple:
    direction, max_depth, max_nodes, max_edges = opts["direction"], opts["max_depth"], opts["max_nodes"], opts["max_edges"]
    filters = {key: opts[key] for key in ("traversable_only", "relationship_types", "static_only", "dynamic_only")}
    existing = {
        str(row[0]) for row in conn.execute("SELECT id FROM graph_nodes WHERE tenant_id = %s AND scan_id = %s", ("default", scan_id))
    }
    existing &= set(roots)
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

    def rows(node_id: str, limit: int) -> tuple[list[Any], bool]:
        return store._filtered_edge_rows(conn, tenant_id="default", scan_id=scan_id, frontier={node_id}, limit=limit, **filters)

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
            neighbours = [n for row in rows(current, max_edges)[0] for n in step(current, store._edge_from_row(row))]
            if not depth_limited and any(n not in visited for n in neighbours):
                depth_limited = True
            continue
        page, hit_limit = rows(current, max_edges - edge_count + 1)
        if hit_limit:
            truncated = True
        for row in page:
            edge = store._edge_from_row(row)
            candidates = step(current, edge)
            if not candidates:
                continue
            edge_count += 1
            if edge_count > max_edges:
                truncated = True
                break
            rel = edge.relationship.value if hasattr(edge.relationship, "value") else str(edge.relationship)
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
        if hit_limit:
            break
        if truncated and edge_count > max_edges:
            break
    if opts["include_roots"]:
        visited.update(existing)
    return visited, depth_by_node, sorted(edges), parents, order, truncated, depth_limited


def _walk(store: Any, *, scan_id: str, roots: list[str], reference: bool, **opts: Any) -> tuple:
    from agent_bom.api.postgres_common import _tenant_connection

    with _tenant_connection(store._pool) as conn:
        if reference:
            return _per_node_reference(store, conn, scan_id=scan_id, roots=roots, **opts)
        _scan, _created, visited, depths, edges, parents, order, truncated, depth_limited = store._walk_graph(
            conn, tenant_id="default", scan_id=scan_id, roots=roots, deadline_monotonic=None, **opts
        )
        return visited, depths, sorted(edges), parents, order, truncated, depth_limited


def test_postgres_batched_walk_matches_the_per_node_walk(migrated_fresh_database):  # noqa: F811
    from agent_bom.api.postgres_graph import PostgresGraphStore

    store = PostgresGraphStore()
    store.save_graph(_tangled(scan_id="main", nodes=180, edges=900, seed=7))
    budgets = ((1, 5000, 25_000, False), (3, 5000, 25_000, True), (6, 40, 25_000, False), (10, 5000, 60, False), (10, 5000, 4, False))
    for direction in ("forward", "reverse", "both"):
        for depth, nodes, max_edges, traversable in budgets:
            for typed in (None, {RelationshipType.USES, RelationshipType.INVOKED}):
                opts = {
                    "direction": direction,
                    "max_depth": depth,
                    "max_nodes": nodes,
                    "max_edges": max_edges,
                    "traversable_only": traversable,
                    "relationship_types": typed,
                    "static_only": False,
                    "dynamic_only": False,
                    "include_roots": True,
                }
                roots = ["n0", "n3", "n3", "missing"]
                batched = _walk(store, scan_id="main", roots=roots, reference=False, **opts)
                assert batched == _walk(store, scan_id="main", roots=roots, reference=True, **opts), opts


def test_postgres_hub_impact_reads_edges_per_batch_not_per_node(migrated_fresh_database, monkeypatch):  # noqa: F811
    from agent_bom.api.postgres_graph import PostgresGraphStore

    store = PostgresGraphStore()
    store.save_graph(_fan_graph(scan_id="fan", leaves=1200))
    calls = 0
    original = store._filtered_edge_rows

    def counting(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(store, "_filtered_edge_rows", counting)
    impact = store.impact_of(tenant_id="default", scan_id="fan", node_id="hub", max_depth=4)
    assert impact is not None and impact["affected_count"] == 2400
    assert calls <= 12, calls
