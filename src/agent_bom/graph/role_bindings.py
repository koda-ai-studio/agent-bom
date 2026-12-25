"""Preserve provider assignments separately from evaluated access and usage."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from typing import Any

from agent_bom.cloud.authorization_evidence import AuthorizationBinding, AuthorizationEvidenceBundle, EvidenceSourceState
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import NodeDimensions, UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType

_SOURCE = "cloud-role-binding"


def _key(provider: str, scope: str) -> str:
    return scope.rstrip("/").casefold() if provider == "azure" else scope


def _scope_node(graph: UnifiedGraph, provider: str, scope: str) -> str:
    """Keep unmatched policy scopes distinct from discovered resource inventory."""
    node_id = f"policy_scope:{provider}:{_key(provider, scope)}"
    if node_id not in graph.nodes:
        graph.add_node(
            UnifiedNode(
                id=node_id,
                entity_type=EntityType.RESOURCE,
                label=f"Policy scope · {scope.rstrip('/').rsplit('/', 1)[-1] or scope}",
                attributes={"cloud_provider": provider, "policy_scope": scope, "source": _SOURCE},
                dimensions=NodeDimensions(cloud_provider=provider, surface="identity"),
                data_sources=[_SOURCE],
            )
        )
    return node_id


def project_bindings(
    graph: UnifiedGraph,
    inventory: Mapping[str, Any],
    bundle: AuthorizationEvidenceBundle,
    resources: list[tuple[UnifiedNode, str]],
    principal: Callable[[AuthorizationBinding], str],
) -> None:
    provider = bundle.provider.value
    feed = "role_assignments" if provider == "azure" else "allow_policies"
    if inventory.get("status") not in ("ok", "partial") or feed in bundle.duplicate_source_names():
        return
    if bundle.source_state(feed) not in (EvidenceSourceState.COMPLETE, EvidenceSourceState.PARTIAL, EvidenceSourceState.TRUNCATED):
        return
    targets: dict[str, set[str]] = defaultdict(set)
    for node, resource in resources:
        targets[_key(provider, resource)].add(node.id)
    names = {
        row["id"]: row["role_name"]
        for row in inventory.get("role_assignments") or ()
        if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("role_name"), str)
    }
    # One edge per principal and scope. Batch before writing so a busy project
    # does not repeatedly serialize an ever-growing receipt list.
    grouped: dict[tuple[str, str], dict[tuple[str, str, str, bool], dict[str, Any]]] = defaultdict(dict)
    for item in bundle.bindings:
        if item.effect.value != "allow" or not (item.principal_id and item.role_id and item.scope and item.binding_id):
            continue
        matches = targets.get(_key(provider, item.scope), set())
        target = next(iter(matches)) if len(matches) == 1 else _scope_node(graph, provider, item.scope)
        conditional = item.condition is not None
        key = (item.binding_id, item.role_id, item.scope, conditional)
        grouped[principal(item), target][key] = {
            "provider": provider,
            "binding_id": item.binding_id,
            "role_id": item.role_id,
            "role_name": names.get(item.binding_id, ""),
            "scope": item.scope,
            "conditional": conditional,
        }
    observed = bundle.observed_at.isoformat() if bundle.observed_at else ""
    for (source, target), rows in grouped.items():
        graph.add_edge(
            UnifiedEdge(
                source=source,
                target=target,
                relationship=RelationshipType.ROLE_BINDING,
                traversable=False,
                valid_from=observed,
                evidence={
                    "source": _SOURCE,
                    "grant_receipts": [rows[k] for k in sorted(rows)],
                    "observed_at": observed,
                    **({} if observed else {"freshness": "unknown"}),
                },
            )
        )
