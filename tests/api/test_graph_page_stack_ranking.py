"""The page's agent stack ranks candidate parents on their ranking fields and hydrates only the ones it keeps.

A canvas page of an 800-agent tenant hydrated 2,545 candidate parents to keep
377: every one decoded its JSON columns only to be ranked and dropped.
"""

from __future__ import annotations

import asyncio

import pytest

from agent_bom.api.graph_page_stack import STACK_FANOUT, page_agent_stack
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode

pytestmark = pytest.mark.graph_contract("warn")


def _graph(tenant: str) -> UnifiedGraph:
    graph = UnifiedGraph(tenant_id=tenant, scan_id="estate")
    graph.add_node(UnifiedNode(id="vuln:CVE-1", entity_type=EntityType.VULNERABILITY, label="CVE-1", risk_score=9.0))
    for index in range(8):
        package, server, agent = f"pkg:lib-{index}", f"server:s-{index}", f"agent:a-{index}"
        graph.add_node(
            UnifiedNode(id=package, entity_type=EntityType.PACKAGE, label=package, risk_score=float(index % 5), attributes={"n": index})
        )
        graph.add_node(UnifiedNode(id=server, entity_type=EntityType.SERVER, label=server, risk_score=float(index)))
        graph.add_node(UnifiedNode(id=agent, entity_type=EntityType.AGENT, label=agent, risk_score=1.0))
        graph.add_edge(UnifiedEdge(source=package, target="vuln:CVE-1", relationship=RelationshipType.VULNERABLE_TO))
        graph.add_edge(UnifiedEdge(source=server, target=package, relationship=RelationshipType.DEPENDS_ON))
        graph.add_edge(UnifiedEdge(source=agent, target=server, relationship=RelationshipType.USES))
    return graph


class _FullHydrationOnly:
    """The same store without ranking fields: the stack hydrates every candidate, as before."""

    def __init__(self, store: SQLiteGraphStore) -> None:
        self.edges_for_node_ids = store.edges_for_node_ids
        self.nodes_by_ids = store.nodes_by_ids


def _counting(store, rows: list[int]):  # noqa: ANN001, ANN202
    async def call(fn, /, *args, **kwargs):  # noqa: ANN001, ANN202
        result = fn(*args, **kwargs)
        if getattr(fn, "__name__", "") == "nodes_by_ids":
            rows.append(len(result))
        return result

    return call


def _summary(ctx):  # noqa: ANN001, ANN202
    edges = [(e.source, e.target, str(getattr(e.relationship, "value", e.relationship))) for e in ctx.edges]
    return [node.to_dict() for node in ctx.nodes], edges, ctx.omitted_parent_links, ctx.budget_exhausted


def test_ranked_stack_equals_full_hydration_and_decodes_fewer_nodes(tmp_path) -> None:
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_graph("tenant-a"))
    store.save_graph(_graph("tenant-b"))
    page = store.nodes_by_ids(tenant_id="tenant-a", scan_id="estate", node_ids={"vuln:CVE-1"})

    full_rows: list[int] = []
    full = asyncio.run(
        page_agent_stack(
            _FullHydrationOnly(store), scan_id="estate", tenant_id="tenant-a", page_nodes=page, call_store=_counting(store, full_rows)
        )
    )
    ranked_rows: list[int] = []
    ranked = asyncio.run(
        page_agent_stack(store, scan_id="estate", tenant_id="tenant-a", page_nodes=page, call_store=_counting(store, ranked_rows))
    )

    assert full.omitted_parent_links == 8 - STACK_FANOUT
    assert _summary(ranked) == _summary(full)
    assert sum(ranked_rows) < sum(full_rows)


def test_rank_fields_stay_in_the_tenant(tmp_path) -> None:
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_graph("tenant-a"))
    assert store.node_rank_fields(tenant_id="tenant-b", scan_id="estate", node_ids={"pkg:lib-1"}) == []
    assert store.node_rank_fields(tenant_id="tenant-a", scan_id="estate", node_ids={"pkg:lib-1", "pkg:missing"}) == [
        ("pkg:lib-1", "package", 1.0)
    ]
