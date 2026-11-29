"""Assemble a ``drill_down`` payload from a stored scope page instead of a loaded graph.

The stored rows (:mod:`agent_bom.graph.drill_materialize`) carry every ranked
field; this module adds only what the page's own node rows supply, so the
payload is the one ``drill_down`` returns over the full snapshot.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from agent_bom.graph.completeness import graph_completeness
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.drill_materialize import DrillChild
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.path_derivation import _node_type_value
from agent_bom.graph.provider_inheritance import provider_fields
from agent_bom.graph.rollup import _filters_dict, _instance_context, _page_meta
from agent_bom.graph.rollup_aggregate import reconciliation_metadata
from agent_bom.graph.rollup_edges import MAX_CROSS_CONTAINER_EDGES, _connections, _entry_connections, edge_count_metadata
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
        "is_container": child.is_container,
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
) -> dict[str, Any]:
    """``drill_down(graph, parent.id)`` with no filters, built from a stored page (children disjoint by construction)."""
    offset = max(0, offset)
    lookup = UnifiedGraph(scan_id=scan_id, tenant_id=tenant_id, created_at=created_at)
    for node in nodes.values():
        lookup.add_node(node)
    rows = [_row(child, nodes[child.child_id], lookup) for child in page]
    page_cut = len(rows) < total
    relationship_edges, edge_meta = _edges({row["id"] for row in rows}, edges, rows, lookup)
    descendants = sum(child.descendant_count for child in page)
    occurrences = sum(int(child.aggregate.get("finding_occurrence_count", 0)) for child in page)
    reconciliation = reconciliation_metadata(
        lookup,
        distinct=descendants,
        memberships=descendants,
        shared=0,
        distinct_occurrences=occurrences,
        occurrence_memberships=occurrences,
    )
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


def drill_payload_from_page(
    page: dict[str, Any] | None,
    fetch_nodes: Callable[[set[str]], dict[str, UnifiedNode]],
    *,
    node_id: str,
    scan_id: str,
    tenant_id: str,
    created_at: str,
    offset: int,
    limit: int | None,
) -> dict[str, Any] | None:
    """A stored page plus the node rows it names, or None when any row is missing (take the load path)."""
    if page is None:
        return None
    children: Sequence[DrillChild] = page["children"]
    nodes = fetch_nodes({node_id, *(child.child_id for child in children)})
    if node_id not in nodes or any(child.child_id not in nodes for child in children):
        return None
    linked = context_link_ids(list(nodes.values())) - set(nodes)
    if linked:
        nodes.update(fetch_nodes(linked))
    return stored_drill_payload(
        scan_id=scan_id,
        tenant_id=tenant_id,
        created_at=created_at,
        parent=nodes[node_id],
        page=children,
        nodes=nodes,
        total=page["total"],
        edges=page["edges"],
        offset=offset,
        limit=limit,
    )


__all__ = ["CONTEXT_LINK_KEYS", "context_link_ids", "drill_payload_from_page", "stored_drill_payload"]
