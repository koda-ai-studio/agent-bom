"""Drill-down answers for large scopes, computed once when a snapshot is written.

``drill_down`` into a scope whose subtree is larger than the drill budget
otherwise loads the whole snapshot (a cold org-sized drill at ~400k nodes took
~17 s). The per-child roll-up for those scopes is fixed by the snapshot, so it
is computed here with the very same ``_aggregate`` call ``drill_down`` makes,
and stored beside the snapshot.

A scope is materialized only when the stored rows reproduce ``drill_down``
exactly for every page:

* its children's subtrees (each child included) are pairwise disjoint and so
  are their finding occurrences, so reconciliation metadata is a sum and every
  descendant rolls up into exactly one child whatever the page;
* its cross-child relationship rows stay within ``MAX_SCOPE_EDGE_ROWS``.

Stored aggregates are unsuppressed. Each scope also records every finding id
under it; a reader holding a suppression that names one of them must not use
the stored rows. Any scope not materialized keeps today's read path.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from agent_bom import config
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.rollup import _aggregate, _container_for, _containment_flags, _contains_children, _node_facts
from agent_bom.graph.rollup_edges import descendants
from agent_bom.graph.rollup_node import ScopeIndex
from agent_bom.graph.types import RelationshipType

#: A scope whose cross-child relationship rows exceed this keeps the load path.
MAX_SCOPE_EDGE_ROWS = 50_000


@dataclass(frozen=True, slots=True)
class DrillChild:
    """One direct child's roll-up entry fields that do not need the node row."""

    child_id: str
    worst_severity_rank: int
    descendant_count: int
    direct_child_count: int
    is_container: bool
    aggregate: dict[str, Any]
    #: ``ScopeIndex.disclosure`` with no exclusions: what ``/graph/node-aggregates`` reports for the child.
    disclosure: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DrillScope:
    """One large scope: its ranked-ready children, cross-child edge rows and finding ids."""

    parent_id: str
    children: list[DrillChild] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)


def _finding_ids(node: UnifiedNode) -> Iterable[str]:
    """Every finding id a suppression could name on *node* (a superset is safe; a miss is not)."""
    attrs = node.attributes or {}
    for key in ("finding_id", "canonical_finding_id"):
        value = attrs.get(key)
        if isinstance(value, str) and value.strip():
            yield value.strip()
    by_asset = attrs.get("finding_ids_by_asset")
    if isinstance(by_asset, dict):
        for ids in by_asset.values():
            if isinstance(ids, list):
                yield from (fid for fid in ids if isinstance(fid, str))


def _edge_rows(graph: UnifiedGraph, owner: dict[str, str], out_edges: dict[str, list[int]]) -> list[dict[str, Any]]:
    """``cross_container_edge_rows`` over every child, before ordering and the presentation cap."""
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}
    for node_id, source_container in owner.items():
        for index in out_edges.get(node_id, ()):
            edge = graph.edges[index]
            target_container = owner.get(edge.target)
            if not target_container or target_container == source_container:
                continue
            relationship = edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)
            entry = aggregated.setdefault(
                (source_container, target_container),
                {
                    "source": source_container,
                    "target": target_container,
                    "count": 0,
                    "relationships": set(),
                    "directions": set(),
                    "rc": Counter(),
                },
            )
            entry["count"] += 1
            entry["relationships"].add(relationship)
            entry["directions"].add(edge.direction)
            entry["rc"][relationship] += 1
    return [
        {
            "source": entry["source"],
            "target": entry["target"],
            "count": entry["count"],
            "relationships": sorted(entry["relationships"]),
            "directions": sorted(entry["directions"]),
            "relationship_counts": dict(sorted(entry["rc"].items())),
        }
        for entry in aggregated.values()
    ]


class _Materializer:
    def __init__(self, graph: UnifiedGraph, budget: int) -> None:
        self.graph = graph
        self.budget = budget
        flags = _containment_flags(graph)
        self.children = _contains_children(graph, flags)
        self.facts = _node_facts(graph)
        self.index = ScopeIndex(graph)
        self.index._children, self.index._facts = self.children, self.facts
        self.out_edges: dict[str, list[int]] = defaultdict(list)
        for index, (edge, contained) in enumerate(zip(graph.edges, flags)):
            if not contained and edge.source in graph.nodes and edge.target in graph.nodes:
                self.out_edges[edge.source].append(index)

    def _disclosure(self, node_id: str, below: list[str]) -> dict[str, Any]:
        """The disclosure the node-aggregates route computes, without keeping its per-scope caches."""
        index = self.index
        index._descendants[node_id] = below
        try:
            return index.disclosure(node_id)
        finally:
            index._descendants.pop(node_id, None)
            index._descendant_sets.pop(node_id, None)
            index._groups.pop(node_id, None)

    def scope(self, parent_id: str, child_descendants: dict[str, list[str]]) -> DrillScope | None:
        graph = self.graph
        members: Counter[str] = Counter()
        occurrences: Counter[str] = Counter()
        rows: list[DrillChild] = []
        owner: dict[str, str] = {}
        for child_id in self.children.get(parent_id, []):
            if child_id not in graph.nodes:
                continue
            below = child_descendants[child_id]
            agg = _aggregate(below, graph, facts=self.facts, scope_root=child_id, occurrence_memberships=occurrences)
            members.update(below)
            members[child_id] += 1
            owner[child_id] = child_id
            for descendant in below:
                owner.setdefault(descendant, child_id)
            direct = self.children.get(child_id, [])
            rows.append(
                DrillChild(
                    child_id=child_id,
                    worst_severity_rank=agg.worst_severity_rank,
                    descendant_count=agg.descendant_count,
                    direct_child_count=len(direct),
                    is_container=_container_for(graph.nodes[child_id], self.children),
                    aggregate=agg.to_dict(),
                    disclosure=self._disclosure(child_id, below),
                )
            )
        if any(count > 1 for count in members.values()) or any(count > 1 for count in occurrences.values()):
            return None
        edges = _edge_rows(graph, owner, self.out_edges)
        if len(edges) > MAX_SCOPE_EDGE_ROWS:
            return None
        finding_ids = sorted({fid for nid in owner for fid in _finding_ids(graph.nodes[nid])})
        return DrillScope(parent_id=parent_id, children=rows, edges=edges, finding_ids=finding_ids)

    def run(self) -> list[DrillScope]:
        scopes: list[DrillScope] = []
        parents: set[str] = {kid for kids in self.children.values() for kid in kids}
        pending = [(nid, descendants(nid, self.children)) for nid in sorted(self.children) if nid not in parents]
        visited: set[str] = set()
        while pending:
            parent_id, below = pending.pop()
            if parent_id in visited or len(below) <= self.budget:
                continue
            visited.add(parent_id)
            child_descendants = {kid: descendants(kid, self.children) for kid in self.children.get(parent_id, [])}
            scope = self.scope(parent_id, child_descendants)
            if scope is not None:
                scopes.append(scope)
            pending.extend((kid, kid_below) for kid, kid_below in child_descendants.items() if len(kid_below) > self.budget)
        return scopes


def materialize_drill_scopes(graph: UnifiedGraph, *, budget: int | None = None) -> list[DrillScope]:
    """Every scope above the drill budget whose drill-down the stored rows reproduce exactly."""
    if budget is None:
        budget = config.GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET
    if len(graph.nodes) <= budget:
        return []
    return _Materializer(graph, budget).run()


__all__ = ["MAX_SCOPE_EDGE_ROWS", "DrillChild", "DrillScope", "materialize_drill_scopes"]
