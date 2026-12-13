"""Assemble ``drill_down`` / ``rollup_view`` payloads from a stored scope page instead of a loaded graph.

The stored rows (:mod:`agent_bom.graph.drill_materialize`) carry every ranked
field; this module adds only what the page's own node rows supply, so each
payload is the one the read path returns over the full snapshot.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any

from agent_bom.graph.completeness import graph_completeness
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.drill_materialize import DrillChild
from agent_bom.graph.drill_overlap import edge_rows, reconciliation_counts
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.path_derivation import _node_type_value
from agent_bom.graph.provider_inheritance import provider_fields
from agent_bom.graph.rollup import _container_for, _filters_dict, _instance_context, _page_meta
from agent_bom.graph.rollup_aggregate import reconciliation_metadata
from agent_bom.graph.rollup_edges import MAX_CROSS_CONTAINER_EDGES, _connections, _entry_connections, combine_reasons, edge_count_metadata
from agent_bom.graph.semantic_layer import semantic_layer

#: Attribute keys ``_instance_context`` resolves to a linked node's label.
CONTEXT_LINK_KEYS: tuple[str, ...] = (
    "workload_id",
    "workload_name",
    "server_name",
    "container_image",
    "image_name",
    "environment",
    "account_id",
    "account_scope",
)


def context_link_ids(nodes: Sequence[UnifiedNode]) -> set[str]:
    """Node ids the page's context fields may name, so their labels can be fetched with the page."""
    linked: set[str] = set()
    for node in nodes:
        attrs = node.attributes or {}
        raw_tags = attrs.get("tags")
        tags: dict[str, Any] = raw_tags if isinstance(raw_tags, dict) else {}
        for key in CONTEXT_LINK_KEYS:
            for value in (attrs.get(key), tags.get(key)):
                if isinstance(value, str) and value.strip():
                    linked.add(value)
    return linked


def _row(child: DrillChild, node: UnifiedNode, lookup: UnifiedGraph) -> dict[str, Any]:
    return {
        "id": node.id,
        "label": node.label,
        "entity_type": _node_type_value(node),
        "semantic_layer": semantic_layer(node),
        "severity": node.severity or "",
        # Older top-level rows marked every orphan as a leaf, even a provider or fleet.
        "is_container": child.is_container or _container_for(node, {}),
        "has_children": child.direct_child_count > 0,
        "direct_child_count": child.direct_child_count,
        "aggregate": dict(child.aggregate),
        "context": _instance_context(node, lookup),
        **provider_fields(node),
    }


def _edges(page_ids: set[str], stored: Sequence[dict[str, Any]], rows: list[dict[str, Any]], lookup: UnifiedGraph) -> tuple[list, dict]:
    kept = [dict(row) for row in stored if row["source"] in page_ids and row["target"] in page_ids]
    kept.sort(key=lambda row: (-int(row["count"]), str(row["source"]), str(row["target"])))
    connections = _entry_connections(kept)
    for row in rows:
        row["connections"] = connections.get(row["id"]) or _connections(0, 0)
    shown = kept[:MAX_CROSS_CONTAINER_EDGES]
    return shown, edge_count_metadata(lookup, returned=len(shown), source_total=len(kept))


def _overlap_edges(
    page: Sequence[DrillChild], rows: list[dict[str, Any]], overlap: dict[str, Any], lookup: UnifiedGraph
) -> tuple[list, dict]:
    entries = [(child.child_id, child.node_index, child.members) for child in page]
    shown, source_total, connections = edge_rows(entries, overlap["edge_blob"], overlap["vocabulary"])
    for row in rows:
        row["connections"] = connections.get(row["id"]) or _connections(0, 0)
    return shown, edge_count_metadata(lookup, returned=len(shown), source_total=source_total)


def _page_parts(
    page: Sequence[DrillChild],
    rows: list[dict[str, Any]],
    edges: Sequence[dict[str, Any]],
    overlap: dict[str, Any] | None,
    lookup: UnifiedGraph,
) -> tuple[list, dict, dict]:
    """The page-dependent parts: relationship rows, their count metadata and the reconciliation metadata."""
    if overlap is None:
        relationship_edges, edge_meta = _edges({row["id"] for row in rows}, edges, rows, lookup)
        descendants = sum(child.descendant_count for child in page)
        occurrences = sum(int(child.aggregate.get("finding_occurrence_count", 0)) for child in page)
        totals = {"distinct": descendants, "memberships": descendants, "shared": 0}
        totals |= {"distinct_occurrences": occurrences, "occurrence_memberships": occurrences}
    else:
        relationship_edges, edge_meta = _overlap_edges(page, rows, overlap, lookup)
        totals = reconciliation_counts([child.members for child in page], [child.occurrences for child in page])
    return relationship_edges, edge_meta, reconciliation_metadata(lookup, **totals)


def _lookup(scan_id: str, tenant_id: str, created_at: str, nodes: dict[str, UnifiedNode]) -> UnifiedGraph:
    lookup = UnifiedGraph(scan_id=scan_id, tenant_id=tenant_id, created_at=created_at)
    for node in nodes.values():
        lookup.add_node(node)
    return lookup


def stored_drill_payload(
    *,
    scan_id: str,
    tenant_id: str,
    created_at: str,
    parent: UnifiedNode,
    page: Sequence[DrillChild],
    nodes: dict[str, UnifiedNode],
    total: int,
    edges: Sequence[dict[str, Any]],
    offset: int,
    limit: int | None,
    overlap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """``drill_down(graph, parent.id)`` with no filters, built from a stored page."""
    offset = max(0, offset)
    lookup = _lookup(scan_id, tenant_id, created_at, nodes)
    rows = [_row(child, nodes[child.child_id], lookup) for child in page]
    page_cut = len(rows) < total
    relationship_edges, edge_meta, reconciliation = _page_parts(page, rows, edges, overlap, lookup)
    return {
        "scan_id": scan_id,
        "tenant_id": tenant_id,
        "created_at": created_at,
        "mode": "drilldown",
        "node": {
            "id": parent.id,
            "label": parent.label,
            "entity_type": _node_type_value(parent),
            "semantic_layer": semantic_layer(parent),
            "severity": parent.severity or "",
            **provider_fields(parent),
        },
        "filters": _filters_dict(None),
        "children": rows,
        "edges": relationship_edges,
        "edge_count_metadata": edge_meta,
        "aggregate_count_metadata": reconciliation,
        "summary": {"direct_child_count": total, "matching_child_count": total, "returned_child_count": len(rows)},
        "pagination": _page_meta(offset=offset, limit=limit, returned=len(rows), total=total),
        "completeness": graph_completeness(
            returned=len(rows),
            total=total,
            truncated=page_cut,
            reason="child_page_limit" if page_cut else "",
        ),
    }


def stored_top_payload(
    *,
    scan_id: str,
    tenant_id: str,
    created_at: str,
    page: Sequence[DrillChild],
    nodes: dict[str, UnifiedNode],
    total: int,
    overlap: dict[str, Any],
    extra: dict[str, Any],
    offset: int,
    limit: int | None,
) -> dict[str, Any]:
    """``rollup_view(graph)`` with no filters, built from the stored top level."""
    lookup = _lookup(scan_id, tenant_id, created_at, nodes)
    rows = [_row(child, nodes[child.child_id], lookup) for child in page]
    relationship_edges, edge_meta, reconciliation = _page_parts(page, rows, [], overlap, lookup)
    stored = extra["summary"]
    page_cut = len(rows) < total
    truncated_orphans = int(stored["orphan_truncated_count"])
    summary = {
        "total_nodes": stored["total_nodes"],
        "total_nodes_source": stored["total_nodes"],
        "total_edges": stored["total_edges"],
        "top_level_count": total,
        "returned_top_level_count": len(rows),
        **{key: stored[key] for key in ("container_count", "orphan_count", "orphan_shown_count", "orphan_truncated_count")},
        **{key: stored[key] for key in ("issue_severity_counts", "issue_count", "finding_occurrence_count", "severity_basis")},
    }
    return {
        "scan_id": scan_id,
        "tenant_id": tenant_id,
        "created_at": created_at,
        "mode": "rollup",
        "filters": _filters_dict(None),
        "top_level": rows,
        "edges": relationship_edges,
        "edge_count_metadata": edge_meta,
        "aggregate_count_metadata": reconciliation,
        "orphan_summary": extra["orphan_summary"],
        "summary": summary,
        "pagination": _page_meta(offset=offset, limit=limit, returned=len(rows), total=total),
        "completeness": graph_completeness(
            returned=len(rows),
            total=int(stored["container_count"]) + int(stored["orphan_count"]),
            truncated=page_cut or bool(truncated_orphans),
            reason=combine_reasons("top_level_page_limit" if page_cut else "", "orphan_limit" if truncated_orphans else ""),
        ),
    }


def page_nodes(
    page: Sequence[DrillChild], fetch_nodes: Callable[[set[str]], dict[str, UnifiedNode]], *extra_ids: str
) -> dict[str, UnifiedNode] | None:
    """The page's node rows and every node their context fields name; None when any page node is missing."""
    wanted = {*extra_ids, *(child.child_id for child in page)}
    nodes = fetch_nodes(wanted) if wanted else {}
    if any(node_id not in nodes for node_id in wanted):
        return None
    linked = context_link_ids(list(nodes.values())) - set(nodes)
    if linked:
        nodes.update(fetch_nodes(linked))
    return nodes


def sibling_parent(node_ids: Sequence[str], rows: Sequence[Sequence[Any]]) -> str | None:
    """A stored scope listing every named node as a direct child, from ``(parent_id, child_id, ...)`` rows.

    Children of one stored scope never contain one another (a parent above a
    sibling is dropped from the tree), so each one's disclosure excludes
    nothing, as on the load path. The top level is no parent.
    """
    parents: dict[str, set[str]] = {}
    for row in rows:
        if str(row[0]):
            parents.setdefault(str(row[1]), set()).add(str(row[0]))
    if not node_ids or any(node_id not in parents for node_id in node_ids):
        return None
    shared = set.intersection(*(parents[node_id] for node_id in node_ids))
    return min(shared) if shared else None


def stored_node_aggregate_rows(
    node_ids: Sequence[str], rows: Sequence[Sequence[Any]], parent_id: str, nodes: dict[str, UnifiedNode]
) -> list[dict[str, Any]] | None:
    """``/graph/node-aggregates`` rows from ``(parent_id, child_id, aggregate, disclosure)`` rows under *parent_id*."""
    stored = {str(row[1]): row for row in rows if str(row[0]) == parent_id}
    if any(node_id not in nodes or node_id not in stored for node_id in node_ids):
        return None
    return [
        {
            "node_id": node_id,
            "semantic_layer": semantic_layer(nodes[node_id]),
            "aggregate": json.loads(stored[node_id][2]),
            "finding_disclosure": json.loads(stored[node_id][3]),
        }
        for node_id in node_ids
    ]


__all__ = [
    "CONTEXT_LINK_KEYS",
    "context_link_ids",
    "page_nodes",
    "sibling_parent",
    "stored_drill_payload",
    "stored_node_aggregate_rows",
    "stored_top_payload",
]
