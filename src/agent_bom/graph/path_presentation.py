"""Path presentation keys computed from a graph's hop nodes.

Shared by the fix-first view, which groups ranked paths by these keys, and by
snapshot persistence, which fixes that grouping once per snapshot.
"""

from __future__ import annotations

from urllib.parse import quote

from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.exposure import _finding_ids_for_nodes
from agent_bom.graph.types import EntityType


def _node_labels_for_types(graph: UnifiedGraph, path_hops: list[str], entity_types: set[EntityType]) -> list[str]:
    labels: list[str] = []
    seen: set[str] = set()
    for hop in path_hops:
        node = graph.nodes.get(hop)
        if not node or node.entity_type not in entity_types:
            continue
        label = node.label or node.id
        key = label.lower()
        if key in seen:
            continue
        labels.append(label)
        seen.add(key)
    return labels


def _finding_ids_for_path(graph: UnifiedGraph, path_hops: list[str], vuln_ids: list[str]) -> list[str]:
    return _finding_ids_for_nodes(graph.nodes, path_hops, vuln_ids)


def _finding_labels_for_path(graph: UnifiedGraph, path_hops: list[str], vuln_ids: list[str]) -> list[str]:
    """Return operator-readable advisory/node labels, never canonical UUIDs."""
    from agent_bom.graph.asset_entity import finding_id_from_node_attributes

    labels: list[str] = []
    seen: set[str] = set()

    def add(value: object) -> None:
        text = str(value or "").strip()
        if not text or text.lower() in seen:
            return
        labels.append(text)
        seen.add(text.lower())

    for hop in path_hops:
        node = graph.nodes.get(hop)
        if not node or node.entity_type not in {EntityType.VULNERABILITY, EntityType.MISCONFIGURATION}:
            continue
        attrs = node.attributes if isinstance(node.attributes, dict) else {}
        canonical = finding_id_from_node_attributes(attrs)
        for key in ("cve_id", "vulnerability_id", "advisory_id", "rule_id", "title"):
            if attrs.get(key):
                add(attrs[key])
                break
        else:
            if node.label and node.label != canonical:
                add(node.label)
    for value in vuln_ids:
        if value and value not in _finding_ids_for_nodes(graph.nodes, path_hops, []):
            add(value)
    return labels


def _identity_finding_ids_for_path(graph: UnifiedGraph, path: AttackPath) -> list[str]:
    """Canonical occurrence identities scoped to assets on the path."""
    from agent_bom.graph.asset_entity import finding_ids_for_asset_path

    stamped = [
        finding_id
        for hop in path.hops
        if (node := graph.nodes.get(hop)) is not None
        for finding_id in finding_ids_for_asset_path(node.attributes, path.hops)
    ]
    candidates = stamped or list(path.finding_ids) or _finding_ids_for_path(graph, path.hops, path.vuln_ids)
    return list(dict.fromkeys(value for value in candidates if value))


def _node_ids_for_types(graph: UnifiedGraph, path_hops: list[str], entity_types: set[EntityType]) -> list[str]:
    return sorted({hop for hop in path_hops if (node := graph.nodes.get(hop)) is not None and node.entity_type in entity_types})


def _path_semantic_key(graph: UnifiedGraph, path: AttackPath) -> str:
    """Stable presentation identity; asset/agent dimensions prevent over-collapse."""
    findings = sorted(label.lower() for label in _finding_labels_for_path(graph, path.hops, path.vuln_ids))
    if not findings:
        findings = sorted(_identity_finding_ids_for_path(graph, path)) or [path.target]
    agents = _node_ids_for_types(
        graph,
        path.hops,
        {EntityType.AGENT, EntityType.USER, EntityType.GROUP, EntityType.SERVICE_ACCOUNT},
    ) or [path.source]
    packages = _node_ids_for_types(graph, path.hops, {EntityType.PACKAGE})
    assets = _node_ids_for_types(graph, path.hops, {EntityType.SERVER, EntityType.CONTAINER, EntityType.CLOUD_RESOURCE})
    parts = (
        ("finding", findings),
        ("agent", agents),
        ("package", packages),
        ("asset", assets),
    )
    return "&".join(f"{name}={quote(','.join(values), safe='')}" for name, values in parts)


__all__ = [
    "_finding_ids_for_path",
    "_finding_labels_for_path",
    "_identity_finding_ids_for_path",
    "_node_ids_for_types",
    "_node_labels_for_types",
    "_path_semantic_key",
]
