"""Drill-down answers for large scopes, computed once when a snapshot is written.

``drill_down`` into a scope whose subtree is larger than the drill budget, the
top-level ``rollup_view`` and ``/graph/scope-findings`` otherwise load the whole
snapshot (a cold org drill at 10^6 connected nodes took ~60 s). The answers'
inputs are fixed by the snapshot, so they are computed here with the same calls
the read paths make, and stored beside the snapshot.

Every child's roll-up and disclosure depend only on its own subtree and are
stored as JSON. Each child also stores its descendant positions (and, where
children share descendants, its occurrence positions), packed with
:mod:`agent_bom.graph.drill_overlap`, so the page-dependent parts of a drill
(reconciliation and first-owner relationship rows) are recomputed exactly
from a page's children. Children with pairwise disjoint subtrees keep stored
relationship rows instead (at most ``MAX_SCOPE_EDGE_ROWS``).

The top level is stored as a virtual scope (parent ``""``): roots and the shown
orphans, ranked by ``rollup_view``'s key, with its summary and orphan summary.

Per snapshot, the index also keeps every node's finding ids by position (a
suppression naming any of a scope's ids sends the read down the load path, so
the unsuppressed stored answers are never served under it) and each finding's
issue-key contributions by holder, from which scope findings are rebuilt.
"""

from __future__ import annotations

import json
from array import array
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any

from agent_bom import config
from agent_bom.core.severity import SEVERITY_RANK
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.drill_overlap import pack
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.rollup import (
    _MAX_TOP_LEVEL_ORPHANS,
    _aggregate,
    _container_for,
    _containment_flags,
    _contains_children,
    _contains_parents,
    _node_facts,
    _roots,
)
from agent_bom.graph.rollup_aggregate import _histogram, orphan_summary
from agent_bom.graph.rollup_edges import descendants
from agent_bom.graph.rollup_issues import ISSUE_SEVERITY_BASIS
from agent_bom.graph.rollup_node import ScopeIndex
from agent_bom.graph.stats_breakdown import stats_breakdown
from agent_bom.graph.types import RelationshipType

#: Disjoint scope: more cross-child relationship rows than this keeps the load path.
MAX_SCOPE_EDGE_ROWS = 50_000
#: Any scope: more non-containment edges under it than this keeps the load path.
MAX_SCOPE_EDGES = 2_000_000
#: The parent id of the stored top level.
TOP_LEVEL = ""


@dataclass(frozen=True, slots=True)
class DrillChild:
    """One entry of a stored scope: ranking fields, its roll-up and disclosure (JSON) and packed positions."""

    child_id: str
    worst_severity_rank: int
    descendant_count: int
    direct_child_count: int
    is_container: bool
    aggregate_json: str
    disclosure_json: str = "{}"
    node_index: int = -1
    members: bytes = b""
    occurrences: bytes = b""

    @property
    def aggregate(self) -> dict[str, Any]:
        return json.loads(self.aggregate_json)

    @property
    def disclosure(self) -> dict[str, Any]:
        """``ScopeIndex.disclosure`` with no exclusions: what ``/graph/node-aggregates`` reports for the child."""
        return json.loads(self.disclosure_json)


@dataclass(slots=True)
class DrillScope:
    """One large scope: its ranked-ready children and the page-independent parts of its answer."""

    parent_id: str
    parent_index: int = -1
    children: list[DrillChild] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    overlap: bool = False
    edge_blob: bytes = b""
    vocabulary: dict[str, list[str]] = field(default_factory=dict)
    #: The stored top level only: ``rollup_view``'s summary and orphan summary.
    extra: dict[str, Any] = field(default_factory=dict)


class DrillIndex(list[DrillScope]):
    """The stored drill scopes, plus the top level and the per-snapshot finding rows."""

    def __init__(self, scopes: Iterable[DrillScope] = ()) -> None:
        super().__init__(scopes)
        self.top: DrillScope | None = None
        #: ``(position, finding_id)`` for every finding id a suppression could name.
        self.finding_ids: list[tuple[int, str]] = []
        #: ``(position, node_id, label, severity)`` for every open finding node.
        self.findings: list[tuple[int, str, str, str]] = []
        #: ``(finding position, holder position or -1 for the whole node, issue key or "")``.
        self.contributions: list[tuple[int, int, str]] = []
        #: Edges per relationship among the snapshot's own nodes: the unfiltered ``snapshot_stats`` breakdown.
        self.relationship_counts: dict[str, int] | None = None
        #: Per-entity-type node, severity and edge counts: type-filtered ``snapshot_stats`` (JSON).
        self.stats_breakdown: str | None = None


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


def _relationship(edge: Any) -> str:
    return edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)


def _edge_rows(edges: list[Any], owner: dict[str, str], out_edges: dict[str, list[int]]) -> list[dict[str, Any]]:
    """``cross_container_edge_rows`` over every child, before ordering and the presentation cap."""
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}
    for node_id, source_container in owner.items():
        for index in out_edges.get(node_id, ()):
            edge = edges[index]
            target_container = owner.get(edge.target)
            if not target_container or target_container == source_container:
                continue
            relationship = _relationship(edge)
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
    def __init__(self, graph: UnifiedGraph, budget: int, flags: list[bool], children: dict[str, list[str]]) -> None:
        self.graph = graph
        self.budget = budget
        self.children = children
        self.facts = _node_facts(graph)
        # Positions follow node id order, the order a full snapshot load yields, so first-in-graph-order
        # choices (an issue group's label and tie-broken severity) match the load path's.
        self.position = {node_id: index for index, node_id in enumerate(sorted(graph.nodes))}
        self.index = ScopeIndex(graph)
        self.index._children, self.index._facts, self.index._position = self.children, self.facts, self.position
        # Positions into the materializer's own list of the edges it reads: a store-backed build's
        # edges iterate in graph order but cannot be indexed.
        self.edges: list[Any] = []
        self.out_edges: dict[str, list[int]] = defaultdict(list)
        for edge, contained in zip(graph.edges, flags):
            if not contained and edge.source in graph.nodes and edge.target in graph.nodes:
                self.out_edges[edge.source].append(len(self.edges))
                self.edges.append(edge)
        del flags
        self.occurrence_ids: dict[str, int] = {}
        self.vocabulary: dict[str, dict[str, int]] = {"relationships": {}, "directions": {}}

    def _disclosure(self, node_id: str, below: list[str]) -> str:
        """The disclosure the node-aggregates route computes, without keeping its per-scope caches."""
        index = self.index
        index._descendants[node_id] = below
        try:
            return json.dumps(index.disclosure(node_id))
        finally:
            index._descendants.pop(node_id, None)
            index._descendant_sets.pop(node_id, None)
            index._groups.pop(node_id, None)

    def _code(self, kind: str, value: str) -> int:
        codes = self.vocabulary[kind]
        return codes.setdefault(value, len(codes))

    def _entry(self, entry_id: str, below: list[str], occurrences: Counter[str], rank: int | None, is_container: bool | None) -> DrillChild:
        """One entry's stored row; its occurrence keys are tallied into *occurrences*."""
        graph = self.graph
        agg = _aggregate(below, graph, facts=self.facts, scope_root=entry_id, occurrence_memberships=occurrences)
        return DrillChild(
            child_id=entry_id,
            worst_severity_rank=agg.worst_severity_rank if rank is None else max(agg.worst_severity_rank, rank),
            descendant_count=agg.descendant_count,
            direct_child_count=len(self.children.get(entry_id, [])),
            is_container=_container_for(graph.nodes[entry_id], self.children) if is_container is None else is_container,
            aggregate_json=json.dumps(agg.to_dict()),
            disclosure_json=self._disclosure(entry_id, below),
            node_index=self.position[entry_id],
            members=pack(sorted(self.position[node_id] for node_id in below)),
        )

    def scope(
        self,
        parent_id: str,
        entries: list[tuple[str, list[str]]],
        *,
        ranks: dict[str, int] | None = None,
        containers: frozenset[str] | None = None,
        force_overlap: bool = False,
    ) -> DrillScope | None:
        """Rows for *entries* (``(id, descendants)`` in any order); ``None`` when the scope must keep the load path.

        Disjointness is a size test (one member set and one occurrence-position set, not per-member
        counters), and the descendant -> entry owner map is built only for disjoint scopes, which need it.
        """
        domain: set[str] = set()
        occurred: set[int] = set()
        memberships = occurrence_count = 0
        rows: list[DrillChild] = []
        for entry_id, below in entries:
            own: Counter[str] = Counter()
            rank = None if ranks is None else ranks[entry_id]
            child = self._entry(entry_id, below, own, rank, True if containers is not None and entry_id in containers else None)
            positions = [self._occurrence(key) for key in sorted(own)]
            rows.append(replace(child, occurrences=pack(sorted(positions))))
            occurred.update(positions)
            occurrence_count += len(positions)
            domain.add(entry_id)
            domain.update(below)
            memberships += len(below) + 1
        parent_index = self.position.get(parent_id, -1)
        if not force_overlap and len(domain) == memberships and len(occurred) == occurrence_count:
            owner = {descendant: entry_id for entry_id, below in entries for descendant in (entry_id, *below)}
            edges = _edge_rows(self.edges, owner, self.out_edges)
            if len(edges) > MAX_SCOPE_EDGE_ROWS:
                return None
            return DrillScope(parent_id=parent_id, parent_index=parent_index, children=rows, edges=edges)
        quads = array("I", self._quads(domain))
        if len(quads) // 4 > MAX_SCOPE_EDGES:
            return None
        vocabulary = {kind: sorted(codes, key=codes.__getitem__) for kind, codes in self.vocabulary.items()}
        return DrillScope(
            parent_id=parent_id, parent_index=parent_index, children=rows, overlap=True, edge_blob=pack(quads), vocabulary=vocabulary
        )

    def _occurrence(self, key: str) -> int:
        ids = self.occurrence_ids
        return ids.setdefault(key, len(ids))

    def _quads(self, domain: set[str]) -> Iterator[int]:
        position = self.position
        # Position order: the bytes and first-seen vocabulary codes are then the same in every process.
        for node_id in sorted(domain, key=position.__getitem__):
            for index in self.out_edges.get(node_id, ()):
                edge = self.edges[index]
                if edge.target in domain:
                    yield position[node_id]
                    yield position[edge.target]
                    yield self._code("relationships", _relationship(edge))
                    yield self._code("directions", edge.direction)

    def run(self) -> DrillIndex:
        index = DrillIndex()
        parents: set[str] = {kid for kids in self.children.values() for kid in kids}
        # Depth-first, one scope's descendant lists at a time: a big child is re-walked when it is reached
        # rather than holding every pending sibling's list (peak memory bounded by one path, not one level).
        pending = [nid for nid in sorted(self.children) if nid not in parents]
        visited: set[str] = set()
        while pending:
            parent_id = pending.pop()
            if parent_id in visited:
                continue
            if len(descendants(parent_id, self.children)) <= self.budget:
                continue
            entries = [(kid, descendants(kid, self.children)) for kid in self.children.get(parent_id, [])]
            visited.add(parent_id)
            scope = self.scope(parent_id, entries)
            if scope is not None:
                index.append(scope)
            pending.extend(kid for kid, below in entries if len(below) > self.budget)
            del entries
        index.top = self._top_level()
        self._finding_rows(index)
        return index

    def _top_level(self) -> DrillScope | None:
        """``rollup_view`` with no filters, as a virtual scope."""
        graph, children = self.graph, self.children
        root_ids = [nid for nid in _roots(graph, children, _contains_parents(children)) if nid in graph.nodes]
        rolled_up: set[str] = set()
        entries: list[tuple[str, list[str]]] = []
        for root_id in root_ids:
            below = descendants(root_id, children)
            rolled_up.add(root_id)
            rolled_up.update(below)
            entries.append((root_id, below))
        orphan_ids = [nid for nid in sorted(graph.nodes) if nid not in rolled_up]
        del rolled_up

        def orphan_rank(nid: str) -> tuple[int, float, str]:
            node = graph.nodes[nid]
            return (-SEVERITY_RANK.get((node.severity or "").lower(), 0), -float(node.risk_score or 0.0), nid)

        ranked = sorted(orphan_ids, key=orphan_rank)
        shown, truncated = ranked[:_MAX_TOP_LEVEL_ORPHANS], ranked[_MAX_TOP_LEVEL_ORPHANS:]
        entries.extend((nid, descendants(nid, children)) for nid in shown)
        ranks = {nid: SEVERITY_RANK.get((graph.nodes[nid].severity or "").lower(), 0) for nid, _below in entries}
        scope = self.scope(TOP_LEVEL, entries, ranks=ranks, containers=frozenset(root_ids), force_overlap=True)
        if scope is None:
            return None
        orphan_agg = _aggregate(orphan_ids, graph, facts=self.facts)
        estate_agg = _aggregate(list(graph.nodes), graph, facts=self.facts)
        scope.extra = {
            "orphan_summary": orphan_summary(graph, orphan_agg, total=len(orphan_ids), shown=len(shown), truncated_ids=truncated),
            "summary": {
                "total_nodes": len(graph.nodes),
                "total_edges": len(graph.edges),
                "container_count": len(root_ids),
                "orphan_count": len(orphan_ids),
                "orphan_shown_count": len(shown),
                "orphan_truncated_count": len(truncated),
                "issue_severity_counts": _histogram(estate_agg.severity_counts),
                "issue_count": estate_agg.issue_count,
                "finding_occurrence_count": estate_agg.finding_occurrence_count,
                "severity_basis": ISSUE_SEVERITY_BASIS,
            },
        }
        return scope

    def _finding_rows(self, index: DrillIndex) -> None:
        graph, position = self.graph, self.position
        for node_id, node in graph.nodes.items():
            index.finding_ids.extend((position[node_id], fid) for fid in sorted(set(_finding_ids(node))))
        for node_id, fact in self.facts.items():
            finding = fact[5]
            if finding is None:
                continue
            here = position[node_id]
            node = graph.nodes[node_id]
            index.findings.append((here, node_id, node.label, node.severity))
            index.contributions.extend((here, -1, key) for key in finding.issues)
            for holder in finding.holders:
                if holder not in position:
                    continue  # never inside a scope: the whole-node keys apply, as when it is absent
                keys = finding.by_holder.get(holder, ((), ()))[0]
                index.contributions.extend((here, position[holder], key) for key in keys or ("",))


def materialize_drill_scopes(graph: UnifiedGraph, *, budget: int | None = None) -> DrillIndex:
    """Every scope above the drill budget, the top level and the finding rows; empty for a small graph."""
    if budget is None:
        budget = config.GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET
    index = DrillIndex()
    if len(graph.nodes) > budget:
        flags = _containment_flags(graph)
        children = _contains_children(graph, flags)
        # Without a scope above the budget no drill reads stored rows: skip the per-node facts, positions
        # and finding rows (about half a full copy of the graph) rather than store an unread index.
        if _has_large_scope(children, budget):
            materializer = _Materializer(graph, budget, flags, children)
            del flags, children  # held by the materializer only as long as it needs them
            index = materializer.run()
            del materializer
    index.relationship_counts = relationship_counts(graph)
    index.stats_breakdown = stats_breakdown(graph)
    return index


def _has_large_scope(children: dict[str, list[str]], budget: int) -> bool:
    """Whether some containment root's subtree exceeds the drill budget (a cycle with no root counts as large)."""
    if not children:
        return False
    parents = {kid for kids in children.values() for kid in kids}
    roots = [node_id for node_id in children if node_id not in parents]
    return not roots or any(len(descendants(root, children)) > budget for root in roots)


def relationship_counts(graph: UnifiedGraph) -> dict[str, int]:
    """``snapshot_stats``' relationship breakdown: edges whose endpoints are both nodes of the snapshot."""
    nodes = graph.nodes
    counts = Counter(_relationship(edge) for edge in graph.edges if edge.source in nodes and edge.target in nodes)
    return dict(sorted(counts.items()))


__all__ = [
    "MAX_SCOPE_EDGES",
    "MAX_SCOPE_EDGE_ROWS",
    "TOP_LEVEL",
    "DrillChild",
    "DrillIndex",
    "DrillScope",
    "materialize_drill_scopes",
    "relationship_counts",
]
