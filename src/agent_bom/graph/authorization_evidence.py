"""Project proven Azure/GCP authorization decisions into the unified graph.

The provider collectors and normalizers own evidence completeness.  This module
only emits traversable graph edges when the fail-closed evaluator returns an
explicit ``ALLOW`` for a concrete action and resource.  Partial, conditional,
stale, truncated, or otherwise unresolved evidence is retained as a typed graph
analysis status and never converted into reachability.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agent_bom.cloud.authorization_evidence import (
    AuthorizationBinding,
    AuthorizationDecision,
    AuthorizationEvidenceBundle,
    AuthorizationProvider,
)
from agent_bom.cloud.azure_rbac_evidence import normalize_azure_rbac_inventory
from agent_bom.cloud.gcp_iam_evidence import normalize_gcp_iam_inventory
from agent_bom.graph.analysis import GraphAnalysisState, GraphAnalysisStatus
from agent_bom.graph.authorization_boundaries import AuthorizationBoundaries, decision_receipt, evaluate_request
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge, merge_edge_evidence
from agent_bom.graph.identity_nodes import PrincipalIndex, unresolved_principal_node_id
from agent_bom.graph.node import NodeDimensions, UnifiedNode
from agent_bom.graph.role_bindings import project_bindings
from agent_bom.graph.types import EntityType, RelationshipType

_SOURCE = "authorization-evidence"
_MAX_EVALUATIONS = 100_000

_PRINCIPAL_TYPES: dict[str, EntityType] = {
    "group": EntityType.GROUP,
    "managedidentity": EntityType.MANAGED_IDENTITY,
    "managed-identity": EntityType.MANAGED_IDENTITY,
    "public": EntityType.FEDERATED_IDENTITY,
    "serviceaccount": EntityType.SERVICE_ACCOUNT,
    "service-account": EntityType.SERVICE_ACCOUNT,
    "serviceprincipal": EntityType.SERVICE_PRINCIPAL,
    "service-principal": EntityType.SERVICE_PRINCIPAL,
    "user": EntityType.USER,
}


def has_authoritative_authorization_evidence(inventory: Any) -> bool:
    """Return whether *inventory* carries the authoritative collector contract."""
    if not isinstance(inventory, Mapping):
        return False
    provider = str(inventory.get("provider") or "").strip().lower()
    marker = inventory.get("authorization_evidence")
    if not isinstance(marker, Mapping):
        return False
    if provider == AuthorizationProvider.AZURE.value:
        return isinstance(inventory.get("authorization_sources"), list)
    if provider == AuthorizationProvider.GCP.value:
        return isinstance(inventory.get("iam_sources"), list)
    return False


def _bundle(inventory: Mapping[str, Any]) -> AuthorizationEvidenceBundle | None:
    provider = str(inventory.get("provider") or "").strip().lower()
    if provider == AuthorizationProvider.AZURE.value:
        return normalize_azure_rbac_inventory(inventory)
    if provider == AuthorizationProvider.GCP.value:
        return normalize_gcp_iam_inventory(inventory)
    return None


def _principal_type(binding: AuthorizationBinding) -> EntityType:
    key = binding.principal_type.strip().lower().replace("_", "")
    return _PRINCIPAL_TYPES.get(key, EntityType.SERVICE_ACCOUNT)


def _principal_node(graph: UnifiedGraph, binding: AuthorizationBinding, provider: str, index: PrincipalIndex | None = None) -> str:
    principal_id = binding.principal_id.strip()
    entity_type = _principal_type(binding)
    index = index or PrincipalIndex(graph, provider)
    matched = index.find(entity_type, principal_id)
    if matched is not None:
        return matched

    node_id = unresolved_principal_node_id(graph, provider, entity_type, principal_id)
    graph.add_node(
        UnifiedNode(
            id=node_id,
            entity_type=entity_type,
            label=principal_id,
            attributes={
                "principal_id": principal_id,
                "principal_type": binding.principal_type,
                "cloud_provider": provider,
                "authorization_evidence_state": "observed",
            },
            data_sources=[_SOURCE],
            dimensions=NodeDimensions(cloud_provider=provider, surface="identity"),
        )
    )
    index.add(graph.nodes[node_id])
    return node_id


def _canonical_resource(node: UnifiedNode, bundle: AuthorizationEvidenceBundle) -> str:
    resource_id = str(node.attributes.get("resource_id") or "").strip().rstrip("/")
    if node.entity_type is EntityType.ACCOUNT:
        account_id = str(node.attributes.get("account_id") or "").strip()
        if bundle.provider is AuthorizationProvider.AZURE and account_id:
            return f"/subscriptions/{account_id}"
        if bundle.provider is AuthorizationProvider.GCP and account_id:
            return f"projects/{account_id}"
    if bundle.provider is AuthorizationProvider.AZURE:
        return resource_id if resource_id.casefold().startswith("/subscriptions/") else ""
    return resource_id if resource_id.startswith(("projects/", "folders/", "organizations/", "//")) else ""


def _resource_nodes(graph: UnifiedGraph, bundle: AuthorizationEvidenceBundle) -> list[tuple[UnifiedNode, str]]:
    provider = bundle.provider.value
    candidates: list[tuple[UnifiedNode, str]] = []
    for node in graph.nodes.values():
        if node.entity_type not in {EntityType.ACCOUNT, EntityType.CLOUD_RESOURCE, EntityType.DATA_STORE, EntityType.RESOURCE}:
            continue
        if str(node.attributes.get("cloud_provider") or "").strip().lower() != provider:
            continue
        resource = _canonical_resource(node, bundle)
        if resource:
            candidates.append((node, resource))
    return sorted(candidates, key=lambda item: item[0].id)


def _permission_values(bundle: AuthorizationEvidenceBundle, binding: AuthorizationBinding) -> tuple[str, ...]:
    role = bundle.role_definition(binding.role_id) if binding.role_id else None
    values = binding.permissions + binding.data_permissions + (role.permissions if role else ()) + (role.data_permissions if role else ())
    return tuple(sorted({value.strip() for value in values if value.strip()}))


def _service_tokens(node: UnifiedNode) -> set[str]:
    attrs = node.attributes
    return {
        str(attrs.get("cloud_service") or "").strip().lower(),
        str(attrs.get("resource_type") or "").strip().lower(),
        str(attrs.get("resource_kind") or "").strip().lower(),
        node.label.lower(),
    }


def _action_relevant(provider: AuthorizationProvider, action: str, node: UnifiedNode) -> bool:
    """Conservatively associate a provider action with its resource family."""
    tokens = " ".join(_service_tokens(node))
    if node.entity_type is EntityType.ACCOUNT:
        if provider is AuthorizationProvider.AZURE:
            return action.casefold().startswith(("microsoft.resources/", "microsoft.authorization/"))
        return action.startswith("resourcemanager.")
    if provider is AuthorizationProvider.AZURE:
        namespace = action.partition("/")[0].casefold().removeprefix("microsoft.")
        aliases = {
            "storage": ("storage", "bucket", "disk"),
            "compute": ("compute", "vm", "instance", "disk"),
            "keyvault": ("key vault", "secret"),
            "containerregistry": ("registry",),
            "containerservice": ("kubernetes", "container"),
            "sql": ("database", "sql"),
            "network": ("network", "firewall", "load balancer", "public ip"),
            "managedidentity": ("identity",),
        }
        return any(alias in tokens for alias in aliases.get(namespace, (namespace,)))
    service = action.partition(".")[0].lower()
    aliases = {
        "storage": ("gcs", "storage", "bucket", "disk"),
        "compute": ("compute", "instance", "disk", "network", "firewall"),
        "container": ("gke", "container", "kubernetes"),
        "run": ("cloud run", "function"),
        "cloudfunctions": ("cloud function", "function"),
        "cloudsql": ("cloud sql", "database"),
        "pubsub": ("pubsub", "messaging"),
    }
    return any(alias in tokens for alias in aliases.get(service, (service,)))


def _concrete_actions(bundle: AuthorizationEvidenceBundle, binding: AuthorizationBinding, node: UnifiedNode) -> tuple[str, ...]:
    permissions = _permission_values(bundle, binding)
    # Exact permissions are directly provable. Wildcards are not requests, so
    # probe a small provider/resource-specific catalog only when the evaluator
    # can verify that concrete probe against the wildcard and all deny/boundary
    # evidence. This keeps the edge concrete and reviewable.
    exact = {action for action in permissions if "*" not in action and _action_relevant(bundle.provider, action, node)}
    probes = _RESOURCE_PROBES.get(bundle.provider, ())
    for action in probes:
        if not _action_relevant(bundle.provider, action, node):
            continue
        if any(_pattern_allows(bundle.provider, action, pattern) for pattern in permissions if "*" in pattern):
            exact.add(action)
    return tuple(sorted(exact))


def _pattern_allows(provider: AuthorizationProvider, action: str, pattern: str) -> bool:
    from fnmatch import fnmatchcase

    if provider is AuthorizationProvider.AZURE:
        return fnmatchcase(action.casefold(), pattern.casefold())
    return fnmatchcase(action, pattern)


_RESOURCE_PROBES: dict[AuthorizationProvider, tuple[str, ...]] = {
    AuthorizationProvider.AZURE: (
        "Microsoft.Authorization/roleAssignments/write",
        "Microsoft.Compute/virtualMachines/read",
        "Microsoft.Compute/virtualMachines/write",
        "Microsoft.KeyVault/vaults/read",
        "Microsoft.Storage/storageAccounts/listKeys/action",
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ),
    AuthorizationProvider.GCP: (
        "cloudsql.instances.get",
        "compute.instances.get",
        "compute.instances.setIamPolicy",
        "container.clusters.get",
        "pubsub.topics.get",
        "resourcemanager.projects.get",
        "resourcemanager.projects.setIamPolicy",
        "storage.buckets.get",
        "storage.objects.create",
        "storage.objects.get",
    ),
}

_IDENTITY_ATTACHMENT_PROBES: dict[AuthorizationProvider, tuple[str, ...]] = {
    AuthorizationProvider.AZURE: ("Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",),
    AuthorizationProvider.GCP: ("iam.serviceAccounts.actAs",),
}


def _attachable_principals(
    graph: UnifiedGraph,
    bundle: AuthorizationEvidenceBundle,
) -> list[tuple[UnifiedNode, str]]:
    candidates: list[tuple[UnifiedNode, str]] = []
    for node in graph.nodes.values():
        if str(node.attributes.get("cloud_provider") or "").strip().lower() != bundle.provider.value:
            continue
        principal_id = str(node.attributes.get("principal_id") or "").strip()
        if bundle.provider is AuthorizationProvider.GCP and node.entity_type is EntityType.SERVICE_ACCOUNT:
            email = str(node.attributes.get("principal_email") or "").strip()
            if not email and "@" in principal_id:
                email = principal_id.removeprefix("serviceAccount:")
            if email:
                candidates.append((node, f"{bundle.scope.rstrip('/')}/serviceAccounts/{email}"))
        elif bundle.provider is AuthorizationProvider.AZURE and node.entity_type is EntityType.MANAGED_IDENTITY:
            resource_id = str(node.attributes.get("principal_resource_id") or "").strip()
            if resource_id.casefold().startswith("/subscriptions/"):
                candidates.append((node, resource_id.rstrip("/")))
    return sorted(candidates, key=lambda item: item[0].id)


def _identity_attachment_actions(bundle: AuthorizationEvidenceBundle, binding: AuthorizationBinding) -> tuple[str, ...]:
    permissions = _permission_values(bundle, binding)
    actions: set[str] = set()
    for probe in _IDENTITY_ATTACHMENT_PROBES[bundle.provider]:
        if probe in permissions or any(_pattern_allows(bundle.provider, probe, pattern) for pattern in permissions if "*" in pattern):
            actions.add(probe)
    return tuple(sorted(actions))


def _principal_resolver(graph: UnifiedGraph, provider: str) -> Callable[[AuthorizationBinding], str]:
    index = PrincipalIndex(graph, provider)
    resolved: dict[tuple[str, str], str] = {}

    def principal(binding: AuthorizationBinding) -> str:
        key = (binding.principal_type, binding.principal_id)
        if key not in resolved:
            resolved[key] = _principal_node(graph, binding, provider, index)
        return resolved[key]

    return principal


def apply_authorization_evidence(graph: UnifiedGraph, inventory: Any) -> dict[str, int]:
    """Emit evaluator-proven access edges and a secret-safe execution status."""
    if not has_authoritative_authorization_evidence(inventory):
        return {}
    if not isinstance(inventory, Mapping):
        return {}
    bundle = _bundle(inventory)
    if bundle is None:
        return {}

    resources = _resource_nodes(graph, bundle)
    attachable_principals = _attachable_principals(graph, bundle)
    provider = bundle.provider.value

    principal = _principal_resolver(graph, provider)
    project_bindings(graph, inventory, bundle, resources, principal)
    return _evaluate_bundle(graph, bundle, resources, attachable_principals, principal)


@dataclass
class _Evaluation:
    bundle: AuthorizationEvidenceBundle
    boundaries: AuthorizationBoundaries = field(default_factory=AuthorizationBoundaries)
    seen: set[tuple[str, str, str]] = field(default_factory=set)
    denied: int = 0
    indeterminate: int = 0
    capped: bool = False
    allow_edges: int = 0
    attachment_edges: int = 0
    unmapped: int = 0

    def receipt(self, principal_id: str, action: str, resource: str, source: str, target: str) -> dict[str, Any] | None:
        key = (principal_id.casefold(), action.casefold(), resource.casefold())
        if key in self.seen:
            return None
        if len(self.seen) >= _MAX_EVALUATIONS:
            self.capped = True
            return None
        self.seen.add(key)
        result = evaluate_request(self.bundle, principal_id, action, resource, source, target, self.boundaries)
        if result.decision is AuthorizationDecision.ALLOW:
            return decision_receipt(self.bundle, principal_id, action, resource, result)
        if result.decision in {AuthorizationDecision.EXPLICIT_DENY, AuthorizationDecision.IMPLICIT_DENY}:
            self.denied += 1
        else:
            self.indeterminate += 1
        return None

    def persist_status(self, graph: UnifiedGraph) -> dict[str, int]:
        reason_codes = self.boundaries.persist(graph)
        limitations = {
            "incomplete_required_sources": bool(self.bundle.incomplete_required_sources()),
            "indeterminate_evaluations": bool(self.indeterminate),
            "unmapped_resources": bool(self.unmapped),
            "evaluation_cap_exceeded": self.capped,
            "identity_attachment_requires_workload_context": bool(self.attachment_edges),
        }
        reason_codes.extend(reason for reason, applies in limitations.items() if applies)
        observed = {
            "allow_edges": self.allow_edges,
            "denied_evaluations": self.denied,
            "evaluated_requests": len(self.seen),
            "indeterminate_evaluations": self.indeterminate,
            "unmapped_resources": self.unmapped,
        }
        graph.analysis_status[f"authorization_evidence:{self.bundle.provider.value}"] = GraphAnalysisStatus(
            status=GraphAnalysisState.LIMITED if reason_codes else GraphAnalysisState.COMPLETE,
            reason_codes=tuple(sorted(reason_codes)),
            limits={"max_evaluations": _MAX_EVALUATIONS},
            observed=observed,
        )
        return observed

    def attachments(
        self,
        graph: UnifiedGraph,
        principal_id: str,
        source: str,
        actions: tuple[str, ...],
        targets: list[tuple[UnifiedNode, str]],
    ) -> None:
        # Attachment authority cannot establish a usable identity session.
        for action in actions:
            for target, resource in targets:
                if target.id == source:
                    continue
                receipt = self.receipt(principal_id, action, resource, source, target.id)
                if self.capped:
                    return
                if receipt is None:
                    continue
                before = len(graph.edges)
                graph.add_edge(
                    UnifiedEdge(
                        source=source,
                        target=target.id,
                        relationship=RelationshipType.CAN_ACCESS,
                        traversable=False,
                        weight=6.0,
                        confidence=1.0,
                        provenance={"source": _SOURCE},
                        evidence={
                            **receipt,
                            "authorization_decisions": [receipt],
                            "authority_effect": "identity_attachment",
                            "required_context": ["workload_control", "identity_attachment", "credential_access"],
                        },
                    )
                )
                if len(graph.edges) > before:
                    self.allow_edges += 1
                    self.attachment_edges += 1


def _evaluate_bundle(
    graph: UnifiedGraph,
    bundle: AuthorizationEvidenceBundle,
    resources: list[tuple[UnifiedNode, str]],
    attachable_principals: list[tuple[UnifiedNode, str]],
    principal: Callable[[AuthorizationBinding], str],
) -> dict[str, int]:
    evaluation = _Evaluation(bundle)
    for binding in bundle.bindings:
        if binding.effect.value != "allow":
            continue
        principal_node_id = principal(binding)
        matched_resource = False
        attachment_actions = _identity_attachment_actions(bundle, binding)
        for resource_node, resource in resources:
            actions = _concrete_actions(bundle, binding, resource_node)
            if not actions:
                continue
            matched_resource = True
            receipts: list[dict[str, Any]] = []
            for action in actions:
                receipt = evaluation.receipt(binding.principal_id, action, resource, principal_node_id, resource_node.id)
                if evaluation.capped:
                    break
                if receipt is not None:
                    receipts.append({**receipt, "principal_node_id": principal_node_id, "target_node_id": resource_node.id})
            if receipts:
                # Persist the bounded evaluation batch once per resource. Rewriting
                # an ever-growing JSON receipt array for every action is quadratic.
                evidence = {**receipts[0], "authorization_decisions": receipts}
                merge_edge_evidence(evidence, {})
                before = len(graph.edges)
                graph.add_edge(
                    UnifiedEdge(
                        source=principal_node_id,
                        target=resource_node.id,
                        relationship=RelationshipType.CAN_ACCESS,
                        weight=4.0,
                        confidence=1.0,
                        valid_from=bundle.observed_at.isoformat() if bundle.observed_at else "",
                        provenance={"source": _SOURCE},
                        evidence=evidence,
                    )
                )
                if len(graph.edges) > before:
                    evaluation.allow_edges += 1
            if evaluation.capped:
                break
        if not matched_resource and not attachment_actions:
            evaluation.unmapped += 1
        if not evaluation.capped:
            evaluation.attachments(graph, binding.principal_id, principal_node_id, attachment_actions, attachable_principals)
        if evaluation.capped:
            break
    return evaluation.persist_status(graph)


__all__ = ["apply_authorization_evidence", "has_authoritative_authorization_evidence"]
