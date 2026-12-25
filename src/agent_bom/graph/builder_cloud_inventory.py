"""Cloud inventory projection: resources, hierarchy and instance-profile wiring."""

from __future__ import annotations

from typing import Any

from agent_bom.graph.builder_network_exposure import _instance_internet_reachable
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.identity_nodes import identity_node_id as _identity_node_id
from agent_bom.graph.node import NodeDimensions, UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType
from agent_bom.graph.util import clean_graph_part as _clean_graph_part


def _role_references(inventory: dict[str, Any], account: str) -> dict[str, set[str]]:
    references: dict[str, set[str]] = {}
    for role in inventory.get("roles", []) or []:
        if not isinstance(role, dict):
            continue
        name = _clean_graph_part(role.get("name"))
        arn = _clean_graph_part(role.get("arn"))
        scope, _, path = arn.partition(":role/")
        if arn and (not path or not scope.startswith("arn:") or not scope.endswith(f":iam::{account}")):
            continue
        # Older reports may carry the role itself instead of a profile.
        for reference in (arn, name):
            if reference and (reference == arn or ":" not in reference):
                references.setdefault(reference, set()).add(arn or name)
        profiles = role.get("instance_profile_arns")
        if arn and isinstance(profiles, list):
            for value in profiles:
                if isinstance(value, str) and value.startswith(scope + ":instance-profile/") and not value.endswith("/"):
                    references.setdefault(value, set()).add(arn)
    return references


def _wire_instance_profile_roles(
    graph: UnifiedGraph,
    inventory: dict[str, Any],
    *,
    provider: str,
    instance_nodes: list[tuple[str, dict[str, Any]]],
) -> None:
    """Resolve exact IAM identity references in the same account and partition."""
    if provider != "aws":
        return
    account = _clean_graph_part(inventory.get("account_id"))
    references = _role_references(inventory, account)
    for inst_node, instance in instance_nodes:
        if instance.get("account_id") and instance["account_id"] != account:
            continue
        profile = _clean_graph_part(instance.get("iam_instance_profile"))
        candidates = references.get(profile)
        if not candidates or len(candidates) != 1:
            continue
        role_arn = next(iter(candidates))
        role_node_id = _identity_node_id(EntityType.ROLE, provider, role_arn)
        if role_node_id not in graph.nodes:
            continue
        evidence = {"source": "cloud-inventory", "reason": "ec2_instance_profile"}
        if ":instance-profile/" in profile:
            evidence["instance_profile_arn"] = profile
        graph.add_edge(
            UnifiedEdge(
                source=inst_node,
                target=role_node_id,
                relationship=RelationshipType.ASSUMES,
                evidence=evidence,
            )
        )
        if _instance_internet_reachable(graph, inst_node, instance):
            graph.nodes[role_node_id].attributes["internet_exposed"] = True


def _add_management_group_hierarchy(graph: UnifiedGraph, inventory: dict[str, Any], *, provider: str, data_sources: list[str]) -> None:
    """Build the management-group → subscription hierarchy as ORG nodes + CONTAINS edges.

    Management groups are the tenant tier above subscriptions. Each becomes an
    ``ORG`` node; its children (nested management groups and subscriptions) are
    linked with ``CONTAINS``, so the graph carries the multi-subscription
    hierarchy and blast-radius can reason across the whole tenant. Subscription
    account nodes are created here if a per-subscription scan hasn't already.
    """
    for mg in inventory.get("management_groups", []) or []:
        if not isinstance(mg, dict):
            continue
        name = _clean_graph_part(mg.get("name"))
        if not name:
            continue
        org_node_id = _identity_node_id(EntityType.ORG, provider, name)
        graph.add_node(
            UnifiedNode(
                id=org_node_id,
                entity_type=EntityType.ORG,
                label=_clean_graph_part(mg.get("display_name")) or name,
                attributes={
                    "management_group_id": _clean_graph_part(mg.get("id")),
                    "cloud_provider": provider,
                    "source": "cloud-inventory",
                },
                data_sources=data_sources,
                dimensions=NodeDimensions(cloud_provider=provider, surface="identity"),
            )
        )
        for child in mg.get("children", []) or []:
            if not isinstance(child, dict):
                continue
            child_name = _clean_graph_part(child.get("name"))
            if not child_name:
                continue
            child_type = str(child.get("type") or "").lower()
            if "managementgroups" in child_type:
                # The child ORG node is created when its own entry is processed.
                child_node_id = _identity_node_id(EntityType.ORG, provider, child_name)
            elif "subscriptions" in child_type:
                child_node_id = _identity_node_id(EntityType.ACCOUNT, provider, child_name)
                graph.add_node(
                    UnifiedNode(
                        id=child_node_id,
                        entity_type=EntityType.ACCOUNT,
                        label=_clean_graph_part(child.get("display_name")) or child_name,
                        attributes={"account_id": child_name, "cloud_provider": provider, "source": "cloud-inventory"},
                        data_sources=data_sources,
                        dimensions=NodeDimensions(cloud_provider=provider, surface="identity"),
                    )
                )
            else:
                continue
            graph.add_edge(
                UnifiedEdge(
                    source=org_node_id,
                    target=child_node_id,
                    relationship=RelationshipType.CONTAINS,
                    evidence={"source": "cloud-inventory"},
                )
            )
