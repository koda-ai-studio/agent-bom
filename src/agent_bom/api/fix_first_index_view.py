"""The unfocused fix-first view answered from the snapshot's fix-first index.

Reads the counts recorded at persist, the paths of the first presentation
groups, the remediation head and the crown-jewel paths, then hydrates only the
nodes and edges those paths touch: their hop nodes, every edge incident to a
card hop (risk signals and exposure relationships read one-hop neighbours),
and the bound finding edges between remediation hops. Cards, remediation and
campaigns are then computed by the same functions as a whole-snapshot read.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from agent_bom.api.routes.graph_routes.payloads import _ensure_attack_campaigns, fix_first_view_payload
from agent_bom.graph import AttackPath, RelationshipType, UnifiedEdge, UnifiedGraph
from agent_bom.graph.analysis import analysis_status_map_from_dict
from agent_bom.graph.fix_first_index import StoredFixFirstIndex
from agent_bom.graph.remediation_priorities import MAX_PATHS, remediation_priorities

# Node ids bound per hydration statement.
_ID_CHUNK = 2_000
# Edges incident to the card hops; a snapshot past this answers from a whole load instead.
CARD_EDGE_BUDGET = 250_000


def _chunks(ids: Iterable[str]) -> Iterable[set[str]]:
    ordered = sorted(ids)
    for start in range(0, len(ordered), _ID_CHUNK):
        yield set(ordered[start : start + _ID_CHUNK])


def _path_nodes(paths: Iterable[AttackPath]) -> set[str]:
    return {node for path in paths for node in (*path.hops, path.source, path.target) if node}


def _edges(
    store: Any, tenant_id: str, scan_id: str, node_ids: set[str], *, direction: str, relationships: set[str] | None
) -> list[UnifiedEdge]:
    edges: list[UnifiedEdge] = []
    for chunk in _chunks(node_ids):
        edges.extend(
            store.edges_for_node_ids(tenant_id=tenant_id, scan_id=scan_id, node_ids=chunk, direction=direction, relationships=relationships)
        )
    return edges


def _subgraph(store: Any, index: StoredFixFirstIndex, tenant_id: str, card_paths: list[AttackPath]) -> UnifiedGraph | None:
    scan_id = index.scan_id
    card_hops = _path_nodes(card_paths)
    incident = _edges(store, tenant_id, scan_id, card_hops, direction="out", relationships=None)
    incident += _edges(store, tenant_id, scan_id, card_hops, direction="in", relationships=None)
    if len(incident) >= CARD_EDGE_BUDGET:
        return None
    head_hops = _path_nodes(index.head)
    head_pairs = {pair for path in index.head for pair in zip(path.hops, path.hops[1:])}
    bound = [
        edge
        for edge in _edges(store, tenant_id, scan_id, head_hops, direction="out", relationships={RelationshipType.VULNERABLE_TO.value})
        if (edge.source, edge.target) in head_pairs
    ]
    node_ids = card_hops | head_hops | _path_nodes(index.jewel_paths) | {node for edge in incident for node in (edge.source, edge.target)}
    graph = UnifiedGraph(scan_id=scan_id, tenant_id=tenant_id, created_at=index.created_at)
    for chunk in _chunks(node_ids):
        for node in store.nodes_by_ids(tenant_id=tenant_id, scan_id=scan_id, node_ids=chunk):
            graph.add_node(node)
    # A whole-snapshot load adds every edge between loaded nodes in (source, target, relationship) order.
    unique = {(edge.source, edge.target, _rel(edge)): edge for edge in (*incident, *bound)}
    for key in sorted(unique):
        edge = unique[key]
        if edge.source in graph.nodes and edge.target in graph.nodes:
            graph.add_stored_edge(edge)
    graph.analysis_status = analysis_status_map_from_dict(index.analysis_status)
    return graph


def _rel(edge: UnifiedEdge) -> str:
    return edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)


def _groups(index: StoredFixFirstIndex) -> list[tuple[AttackPath, list[AttackPath]]]:
    members: dict[int, list[AttackPath]] = {}
    for presentation_index, path in index.group_paths:
        members.setdefault(presentation_index, []).append(path)
    return [(paths[0], paths) for _index, paths in sorted(members.items())]


def fix_first_index_payload(store: Any, *, tenant_id: str, scan_id: str, limit: int, enrich: Any) -> dict[str, Any] | None:
    """The unfocused view for ``limit`` cards, or ``None`` when the snapshot must be read whole."""
    reader = getattr(store, "snapshot_fix_first_index", None)
    if reader is None:
        return None
    index = reader(tenant_id=tenant_id, scan_id=scan_id, groups=limit, head=MAX_PATHS)
    if index is None:
        return None
    groups = _groups(index)
    graph = _subgraph(store, index, tenant_id, [path for _lead, occurrences in groups for path in occurrences])
    if graph is None:
        return None
    graph = enrich(graph, tenant_id)
    _ensure_attack_campaigns(graph, index.jewel_paths)
    return fix_first_view_payload(
        graph,
        groups=groups,
        remediation=remediation_priorities(graph, index.head, population=(index.total_paths, index.exposure_paths)),
        total_paths=index.total_paths,
        matched_paths=index.total_paths,
        presentation_total=index.presentation_groups,
        node_count=index.node_count,
        edge_count=index.edge_count,
        focus={"cve": "", "package": "", "agent": ""},
    )


__all__ = ["CARD_EDGE_BUDGET", "fix_first_index_payload"]
