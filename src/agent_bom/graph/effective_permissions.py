"""Effective-permission computation and privilege-escalation detection.

The identity graph already records direct access (``CAN_ACCESS``), outbound
assume relationships (``ASSUMES`` — principal → role it may assume), inbound
trust (``TRUSTS`` / ``CROSS_ACCOUNT_TRUST`` — role → principal allowed to assume
it, which this overlay does NOT walk as an assume), and group membership
(``MEMBER_OF`` into a ``GROUP``) between principals. This overlay resolves them
into *effective* access — what a principal can reach after assuming
the roles it is allowed to assume and inheriting the access of the groups it
belongs to — and emits ``HAS_PERMISSION`` edges for the transitive closure. A
principal that reaches a resource only by assuming another role is flagged as a
privilege-escalation chain; group-inherited access is recorded as ``group`` and
is not, by itself, an escalation.

Computed over edges already in the graph; no new scanner input. Bounded for
scale: expansion work, output volume and chain depth are bounded.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Mapping

from agent_bom.cloud.aws_iam_evaluator import IamDecision
from agent_bom.cloud.aws_iam_evidence import EvidenceCompleteness
from agent_bom.cloud.normalization import coerce_truthy
from agent_bom.graph.analysis import GraphAnalysisState, GraphAnalysisStatus
from agent_bom.graph.container import InteractionRisk, UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.permission_budget import IncompleteExpansionError, PermissionBudget
from agent_bom.graph.permission_policy import _ACCOUNT_WIDE_IAM_ARN as _ACCOUNT_WIDE_IAM_ARN
from agent_bom.graph.permission_policy import _ADMIN_EQUIVALENCE_PROBES as _ADMIN_EQUIVALENCE_PROBES
from agent_bom.graph.permission_policy import _POLICY_DOC_KEYS as _POLICY_DOC_KEYS
from agent_bom.graph.permission_policy import _admin_equivalence_decisions as _admin_equivalence_decisions
from agent_bom.graph.permission_policy import _admin_resource_scopes as _admin_resource_scopes
from agent_bom.graph.permission_policy import _iter_policy_documents as _iter_policy_documents
from agent_bom.graph.permission_policy import _normalized_policies_for as _normalized_policies_for
from agent_bom.graph.permission_policy import _potential_conditional_admin as _potential_conditional_admin
from agent_bom.graph.types import EntityType, RelationshipType

__all__ = ["_ACCOUNT_WIDE_IAM_ARN", "_ADMIN_EQUIVALENCE_PROBES", "_POLICY_DOC_KEYS", "_admin_equivalence_decisions",
    "_admin_resource_scopes", "_iter_policy_documents", "_normalized_policies_for", "_potential_conditional_admin"]  # fmt: skip

_OVERLAY_SOURCE = "effective-permissions"

_PRINCIPAL_TYPES = frozenset(
    {
        EntityType.USER,
        EntityType.GROUP,
        EntityType.ROLE,
        EntityType.SERVICE_ACCOUNT,
        EntityType.SERVICE_PRINCIPAL,
        EntityType.FEDERATED_IDENTITY,
        EntityType.ACCOUNT,
        EntityType.MANAGED_IDENTITY,
    }
)
_RESOURCE_TYPES = frozenset({EntityType.CLOUD_RESOURCE, EntityType.RESOURCE, EntityType.DATA_STORE})
# Edges that let a principal gain the access of *another* principal by moving outbound. TRUSTS / CROSS_ACCOUNT_TRUST are deliberately
# excluded: those edges are emitted as ``role R -> trusted principal P`` where P is *allowed to assume* R (INBOUND trust). Folding them into
# an assume walk would make an exposed R inherit P's access and mint a false HAS_PERMISSION{assume_chain} edge into P's account — a
# fabricated cross-account kill-chain (the same class #3761 removed from toxic_findings). ASSUMES (principal -> role) is the genuine
# outbound vector; INHERITS is scoped-policy inheritance, also outbound.
_ASSUME_RELS = frozenset({RelationshipType.ASSUMES, RelationshipType.INHERITS})

# Linear inventory indexing remains independent of closure size. Bound both
# repeated visits through shared roles and the materialized permission overlay.
_MAX_EDGE_VISITS = 1_000_000
_MAX_PRINCIPAL_VISITS = 32_768
_MAX_DERIVED_EDGES = 100_000
_MAX_DEPTH = 6
_MAX_PERMISSION_WITNESSES = 16

_ANALYZER = "effective_permissions"
# Between plain escalation (8.5) and confirmed admin escalation (9.0): the target
# holds broad admin authority, but only under unverified request conditions.
_CONDITIONAL_ADMIN_ESCALATION_RISK = 8.75
_ESCALATION_ADMIN_ATTRIBUTES = (
    "escalates_to_admin",
    "escalates_to_conditional_admin",
    "admin_escalation_confidence",
    "admin_escalation_targets",
)
_ADMIN_PRIVILEGE_KEYWORDS = ("administratoraccess", "fullaccess", "poweruseraccess", "iamfullaccess", "*:*", "admin", "owner", "root")


def _supports_authority(edge: UnifiedEdge) -> bool:
    """An affirmative-looking link must not override contradictory source evidence."""
    evidence = edge.evidence
    if edge.direction != "directed" or evidence.get("blocked") or evidence.get("freshness") == "stale":
        return False
    if str(evidence.get("runtime_outcome", "")).lower() in {"blocked", "failed", "denied"}:
        return False
    if "decision" in evidence and str(evidence["decision"]).strip().lower() != "allow":
        return False
    if "authorization_decisions" not in evidence:
        return True
    rows = evidence["authorization_decisions"]
    # Older grant references contain binding IDs and an action without an
    # evaluator result. Preserve their structural evidence, never a denial.
    return (
        isinstance(rows, list)
        and bool(rows)
        and all(
            isinstance(row, dict)
            and (row.get("decision") == "allow" or ("decision" not in row and row.get("action") and row.get("binding_ids")))
            for row in rows
        )
    )


def _validity_instant(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def apply_effective_permissions(graph: UnifiedGraph, *, at: datetime | None = None) -> dict[str, object]:
    """Emit HAS_PERMISSION edges + privilege-escalation signals in place.

    Source windows are evaluated at ``at`` (UTC now by default). A caller
    rebuilding historical authority must supply that historical evaluation time.
    Derived windows retain the witnessed source intervals; existing historical
    derived edges are not rewritten. Never raises into the builder.
    """
    moment = at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        graph.analysis_status[_ANALYZER] = GraphAnalysisStatus(
            status=GraphAnalysisState.SKIPPED, reason_codes=("invalid_permission_evaluation_time",)
        )
        return {"has_permission_edges": 0, "privilege_escalations": 0}
    limits = {
        "max_edge_visits": _MAX_EDGE_VISITS,
        "max_principal_visits": _MAX_PRINCIPAL_VISITS,
        "max_derived_edges": _MAX_DERIVED_EDGES,
        "max_depth": _MAX_DEPTH,
        "max_permission_witnesses": _MAX_PERMISSION_WITNESSES,
    }
    input_limited = graph.completeness.truncated or graph.completeness.depth_limited
    principals = graph.nodes_of_types(_PRINCIPAL_TYPES)
    if not principals:
        graph.analysis_status[_ANALYZER] = GraphAnalysisStatus(
            status=GraphAnalysisState.LIMITED if input_limited else GraphAnalysisState.COMPLETE,
            reason_codes=("incomplete_source_graph",) if input_limited else (),
            limits=limits,
            observed={"principal_count": 0, "privilege_escalations": 0},
        )
        return {"has_permission_edges": 0, "privilege_escalations": 0}
    return _PermissionDerivation(graph, principals, moment, limits, input_limited).run()


class _PermissionDerivation:
    """Per-evaluation authority indexes and bounded evidence witnesses."""

    def __init__(
        self, graph: UnifiedGraph, principals: list[UnifiedNode], moment: datetime, limits: dict[str, int], input_limited: bool
    ) -> None:
        self.graph = graph
        self.principals = principals
        self.moment = moment
        self.limits = limits
        self.input_limited = input_limited
        self.principal_ids = {p.id for p in self.principals}

        self.direct_access: dict[str, set[str]] = defaultdict(set)
        self.assumes: dict[str, set[str]] = defaultdict(set)
        self.member_of_groups: dict[str, set[str]] = defaultdict(set)
        self.access_edges: dict[tuple[str, str], UnifiedEdge] = {}
        self.assume_edges: dict[tuple[str, str], UnifiedEdge] = {}
        self.membership_edges: dict[tuple[str, str], UnifiedEdge] = {}
        self.attached_policy_labels: dict[str, list[str]] = defaultdict(list)
        self.attached_policy_nodes: dict[str, list[UnifiedNode]] = defaultdict(list)
        self.admin_by_policy_actions: set[str] = set()
        self.admin_with_unavailable_policy: set[str] = set()
        self.validity: dict[str, tuple[datetime, datetime | None]] = {}
        self.invalid_validity = 0
        self.excluded_evidence = 0
        self.inactive_edges = 0
        self.temporal_relations = {*_ASSUME_RELS, RelationshipType.CAN_ACCESS, RelationshipType.MEMBER_OF, RelationshipType.ATTACHED}
        self.admin_principals: set[str] = set()
        # Broad admin grants whose Allow conditions (MFA, source IP, region, ...) have not been verified. They feed escalation analysis as a
        # distinct, lower-confidence target and never set ``admin_equivalent``.
        self.conditional_admin_principals: set[str] = set()
        self.admin_via_evaluation = 0
        self.admin_via_scanner = 0
        self.admin_via_heuristic = 0
        self.depth_limited = False
        self.witness_limited = False
        self.edges_added = 0
        self.escalations = 0
        self.budget = PermissionBudget(_MAX_EDGE_VISITS, _MAX_PRINCIPAL_VISITS, _MAX_DERIVED_EDGES)

    def _active_at_evaluation(self, edge: UnifiedEdge) -> bool:
        if edge.relationship in self.temporal_relations:
            start = _validity_instant(edge.valid_from)
            end = _validity_instant(edge.valid_to) if edge.valid_to is not None else None
            if start is None or (edge.valid_to is not None and end is None) or (end is not None and end <= start):
                self.invalid_validity += 1
                return False
            if edge.activity_id == 3 or self.moment < start or (end is not None and self.moment >= end):
                self.inactive_edges += 1
                return False
            if not _supports_authority(edge):
                self.excluded_evidence += 1
                return False
            self.validity[edge.id] = (start, end)
        return True

    def _index_sources(self) -> None:
        for edge in self.graph.edges:
            rel = edge.relationship
            if not self._active_at_evaluation(edge):
                continue
            # Context-only links cannot acquire authority through a derived overlay. Attached policy documents remain available to the
            # policy evaluator; only access, membership and delegation walks require traversability.
            if not edge.traversable and rel in {*_ASSUME_RELS, RelationshipType.CAN_ACCESS, RelationshipType.MEMBER_OF}:
                continue
            if rel == RelationshipType.CAN_ACCESS and edge.source in self.principal_ids:
                target = self.graph.nodes.get(edge.target)
                if target is not None and target.entity_type in _RESOURCE_TYPES:
                    self.direct_access[edge.source].add(edge.target)
                    self.access_edges[(edge.source, edge.target)] = edge
            elif rel in _ASSUME_RELS and edge.source in self.principal_ids and edge.target in self.principal_ids:
                self.assumes[edge.source].add(edge.target)
                key = (edge.source, edge.target)
                if key not in self.assume_edges or edge.id < self.assume_edges[key].id:
                    self.assume_edges[key] = edge
            elif rel == RelationshipType.MEMBER_OF and edge.source in self.principal_ids:
                # A principal inherits the access of every GROUP it belongs to. Group membership is NOT an assume chain, so it is tracked
                # separately and never flagged as privilege escalation.
                target = self.graph.nodes.get(edge.target)
                if target is not None and target.entity_type == EntityType.GROUP:
                    self.member_of_groups[edge.source].add(edge.target)
                    self.membership_edges[(edge.source, edge.target)] = edge
            elif rel == RelationshipType.ATTACHED and edge.source in self.principal_ids:
                policy = self.graph.nodes.get(edge.target)
                if policy is not None and policy.entity_type == EntityType.POLICY:
                    self.attached_policy_labels[edge.source].append(policy.label)
                    self.attached_policy_nodes[edge.source].append(policy)
                    # Action-derived privilege from the scanner (precise, beats name match).
                    if policy.attributes.get("privilege_level") == "admin":
                        self.admin_by_policy_actions.add(edge.source)
                        if not _normalized_policies_for(policy, ()):
                            self.admin_with_unavailable_policy.add(edge.source)

    # Admin-equivalence is derived, in priority order, from:
    #   1. REAL IAM evaluation of attached/inline policy documents (policy
    #      simulation over the actual statements — honors Deny, resource scope,
    #      conditions). This replaces the name/keyword guess for every identity
    #      the evaluator has policy evidence for.
    #   2. The scanner's action-derived ``privilege_level == "admin"`` classification
    #      when collected documents are missing or incomplete. This fallback
    #      ignores Deny, resource scope and conditions, so it cannot override
    #      evaluation of COMPLETE documents.
    #   3. A name/keyword heuristic (AdministratorAccess / *FullAccess / wildcard),
    #      used as a degraded fallback when neither a scanner classification nor
    #      AUTHORITATIVE (COMPLETE) policy evidence is available — the basis is
    #      noted on the node. Evidence that is only PARTIAL/incomplete cannot
    #      authoritatively evaluate the admin probes (the evaluator returns
    #      INDETERMINATE), so it must NOT suppress the heuristic: a role with
    #      AdministratorAccess attached alongside a single malformed statement
    #      still fails toward flagging a possible admin (safe direction).
    def _classify_admins(self) -> None:
        for p in self.principals:
            docs = _normalized_policies_for(p, self.attached_policy_nodes.get(p.id, ()))
            # Evidence is authoritative only when EVERY collected document is COMPLETE. A single PARTIAL document means the evaluator's
            # non-ALLOW verdict is inconclusive, not a real "not admin" — it must not gate out the heuristic.
            evidence_authoritative = bool(docs) and all(d.completeness is EvidenceCompleteness.COMPLETE for d in docs)
            basis: str | None = None
            decisions = _admin_equivalence_decisions(docs) if docs else set()
            pnode = self.graph.nodes.get(p.id) or p
            # Re-evaluation must not retain a previous unconditional admin label.
            pnode.attributes.pop("admin_equivalent", None)
            pnode.attributes.pop("admin_equivalence_basis", None)
            pnode.attributes["admin_equivalence_status"] = "unknown"
            pnode.attributes["admin_equivalence_resource_scopes"] = _admin_resource_scopes(docs)
            if evidence_authoritative:
                if IamDecision.ALLOW in decisions:
                    pnode.attributes["admin_equivalence_status"] = "admin"
                elif IamDecision.INDETERMINATE in decisions:
                    if _potential_conditional_admin(docs):
                        pnode.attributes["admin_equivalence_status"] = "conditional_admin"
                        self.conditional_admin_principals.add(p.id)
                elif p.id not in self.admin_with_unavailable_policy:
                    pnode.attributes["admin_equivalence_status"] = "not_admin"
            if IamDecision.ALLOW in decisions:
                # Real policy evaluation ALLOWs an unrestricted admin/escalation action.
                basis = "policy_evaluation"
                self.admin_via_evaluation += 1
            elif decisions == {IamDecision.EXPLICIT_DENY} or (evidence_authoritative and p.id not in self.admin_with_unavailable_policy):
                # COMPLETE documents did not prove unconditional admin-equivalence. Deny, resource scope and unresolved conditions must not
                # be bypassed by an action-only scanner classification or a policy-name guess. Record the evaluation basis without inventing
                # a request context. An unfetched admin policy remains a degraded signal unless every admin probe is explicitly denied by
                # the collected documents. Re-resolve through the graph before writing so the mutation persists on a store-backed container
                # (the held principal may have been evicted from the LRU during the scan above); in-RAM this is the same object.
                (self.graph.nodes.get(p.id) or p).attributes["admin_equivalence_basis"] = "policy_evaluation"
            elif p.id in self.admin_by_policy_actions:
                basis = "scanner_actions"
                self.admin_via_scanner += 1
            else:
                # No documents, OR only PARTIAL/incomplete evidence (non-authoritative):
                # fall back to the name/keyword heuristic and fail toward flagging.
                haystack = " ".join([p.label, *self.attached_policy_labels.get(p.id, [])]).lower().replace(" ", "")
                if any(kw in haystack for kw in _ADMIN_PRIVILEGE_KEYWORDS):
                    basis = "name_heuristic"
                    self.admin_via_heuristic += 1
            if basis is not None:
                self.admin_principals.add(p.id)
                # Re-resolve before mutating so the write persists store-backed (see above).
                pnode = self.graph.nodes.get(p.id) or p
                pnode.attributes["admin_equivalent"] = True
                pnode.attributes["admin_equivalence_basis"] = basis

    def _walk(
        self, principal_id: str, adjacency: Mapping[str, set[str]], source_edges: Mapping[tuple[str, str], UnifiedEdge]
    ) -> dict[str, tuple[str, ...]]:
        """One deterministic shortest witness per reachable principal, not all paths."""
        paths: dict[str, tuple[str, ...]] = {principal_id: ()}
        frontier = [principal_id]
        for _ in range(_MAX_DEPTH):
            next_frontier: list[str] = []
            for source in frontier:
                targets = adjacency.get(source, set())
                self.budget.visit(len(targets))
                for target in sorted(targets):
                    if target in paths:
                        continue
                    paths[target] = (*paths[source], source_edges[(source, target)].id)
                    next_frontier.append(target)
            frontier = next_frontier
            if not frontier:
                break
        # Cycles and already visited nodes do not imply unexamined authority.
        for source in frontier:
            targets = adjacency.get(source, set())
            self.budget.visit(len(targets))
            if any(target not in paths for target in targets):
                self.depth_limited = True
                break
        paths.pop(principal_id)
        return paths

    def _proves_escalation(self, principal_id: str, groups: Mapping[str, Any], assumed: Mapping[str, Any]) -> bool:
        """Whether an assumed role certainly grants a resource the principal does not already hold.

        Used when listing every resource exceeds the budget. Both walks are
        complete here, so all access the principal already has is known.
        """
        held = [grants for source in (principal_id, *groups) if (grants := self.direct_access.get(source))]
        ceiling = sum(len(grants) for grants in held)
        roles = [grants for role in sorted(assumed) if (grants := self.direct_access.get(role))]
        if any(len(grants) > ceiling for grants in roles):
            return True
        for grants in roles:
            if not self.budget.compare(len(grants) * len(held)):
                return False
            if any(all(resource not in known for known in held) for resource in grants):
                return True
        return False

    def _effective(
        self, principal_id: str, groups: Mapping[str, tuple[str, ...]], assumed: Mapping[str, tuple[str, ...]]
    ) -> tuple[set[str], set[str], set[str], dict[str, dict[str, Any]]]:
        direct = self.direct_access.get(principal_id, set())
        via_group: set[str] = set()
        via_assume: set[str] = set()
        proofs: dict[str, dict[str, Any]] = {}
        for access, sources in (("direct", {principal_id: ()}), ("group", groups), ("assume_chain", assumed)):
            for source, chain in sorted(sources.items()):
                resources = self.direct_access.get(source, set())
                self.budget.visit(len(resources))
                for resource in resources:
                    if access == "group":
                        via_group.add(resource)
                    elif access == "assume_chain":
                        via_assume.add(resource)
                    proof = proofs.setdefault(
                        resource,
                        {
                            "basis": "recorded_graph_connections",
                            "source_scan_id": self.graph.scan_id,
                            "path_selection": "one_shortest_path_per_grant_and_access",
                            "paths": [],
                            "truncated": False,
                        },
                    )
                    if len(proof["paths"]) >= _MAX_PERMISSION_WITNESSES:
                        proof["truncated"] = True
                        self.witness_limited = True
                        continue
                    grant = self.access_edges[(source, resource)]
                    proof["paths"].append(
                        {
                            "access": access,
                            "grant_principal_id": source,
                            "grant_edge_id": grant.id,
                            "source_edge_ids": [*chain, grant.id],
                        }
                    )
        all_resources = direct | via_assume | via_group
        return all_resources, via_assume - direct - via_group, via_group - direct, proofs

    def _witnessed_window(self, proof: Mapping[str, Any]) -> tuple[str, str | None]:
        intervals = []
        for path in proof["paths"]:
            windows = [self.validity[edge_id] for edge_id in path["source_edge_ids"]]
            ends = [end for _start, end in windows if end is not None]
            intervals.append((max(start for start, _end in windows), min(ends) if ends else None))
        # Every retained witness contains the evaluation instant. Their union is
        # therefore contiguous; the chosen bounds cannot bridge an unseen gap.
        start = min(start for start, _end in intervals)
        end = None if any(end is None for _start, end in intervals) else max(end for _start, end in intervals if end is not None)
        return start.isoformat(), end.isoformat() if end is not None else None

    def _emit_escalation(self, principal: UnifiedNode, escalated: set[str], assumed: set[str], *, unlisted: bool = False) -> None:
        """Record an escalation; ``unlisted`` means it is proven but too large to enumerate."""
        if escalated or unlisted:
            principal.attributes["can_escalate_privilege"] = True
            to_admin = bool(assumed & self.admin_principals)
            to_conditional_admin = not to_admin and bool(assumed & self.conditional_admin_principals)
            admin_targets = sorted((assumed & self.admin_principals) | (assumed & self.conditional_admin_principals))
            if to_admin:
                principal.attributes["escalates_to_admin"] = True
                principal.attributes["admin_escalation_confidence"] = "confirmed"
            elif to_conditional_admin:
                principal.attributes["escalates_to_conditional_admin"] = True
                principal.attributes["admin_escalation_confidence"] = "conditional"
            if admin_targets:
                principal.attributes["admin_escalation_targets"] = [
                    {
                        "principal_id": target_id,
                        "admin_equivalence_status": "admin" if target_id in self.admin_principals else "conditional_admin",
                    }
                    for target_id in admin_targets[:_MAX_PERMISSION_WITNESSES]
                ]
            exposed = sorted(
                rid
                for rid in escalated
                if self.graph.nodes.get(rid) and coerce_truthy(self.graph.nodes[rid].attributes.get("internet_exposed"))
            )
            if exposed:
                risk = 9.5
            elif to_admin:
                risk = 9.0
            elif to_conditional_admin:
                risk = _CONDITIONAL_ADMIN_ESCALATION_RISK
            else:
                risk = 8.5
            if to_admin:
                target_phrase = "an admin-privileged role"
            elif to_conditional_admin:
                target_phrase = "a role with conditional admin permissions (conditions not verified)"
            else:
                target_phrase = "another role"
            self.graph.interaction_risks.append(
                InteractionRisk(
                    pattern="privilege_escalation",
                    agents=[principal.label],
                    risk_score=risk,
                    description=(
                        f"{principal.label} reaches "
                        + ("at least one additional resource" if unlisted else f"{len(escalated)} additional resource(s)")
                        + " by assuming "
                        + target_phrase
                        + (f", including {len(exposed)} internet-exposed." if exposed else ".")
                        + (" The full list exceeds the analysis limit, so internet exposure was not checked." if unlisted else "")
                    ),
                    owasp_agentic_tag=None,
                )
            )
            self.escalations += 1

    def run(self) -> dict[str, object]:
        self._index_sources()
        self._classify_admins()
        # Stable selection under tight budgets. A half-computed actor publishes no
        # edges, and an escalation only when its complete walks prove one.
        for principal in sorted(self.principals, key=lambda node: node.id):
            for stale in (*_ESCALATION_ADMIN_ATTRIBUTES, "can_escalate_privilege"):
                principal.attributes.pop(stale, None)
            if principal.id not in self.direct_access and principal.id not in self.assumes and principal.id not in self.member_of_groups:
                continue
            self.budget.principal_visits = 0
            try:
                groups = self._walk(principal.id, self.member_of_groups, self.membership_edges)
                assumed = self._walk(principal.id, self.assumes, self.assume_edges)
            except IncompleteExpansionError:
                continue
            try:
                all_resources, escalated, via_group_only, proofs = self._effective(principal.id, groups, assumed)
                self.budget.check_output(self.edges_added, len(all_resources))
            except IncompleteExpansionError:
                if self._proves_escalation(principal.id, groups, assumed):
                    self._emit_escalation(principal, set(), set(assumed), unlisted=True)
                continue
            for resource_id in sorted(all_resources):
                if resource_id in escalated:
                    via = "assume_chain"
                elif resource_id in via_group_only:
                    via = "group"
                else:
                    via = "direct"
                valid_from, valid_to = self._witnessed_window(proofs[resource_id])
                self.graph.add_edge(
                    UnifiedEdge(
                        source=principal.id,
                        target=resource_id,
                        relationship=RelationshipType.HAS_PERMISSION,
                        valid_from=valid_from,
                        valid_to=valid_to,
                        weight=5.0 if via == "assume_chain" else 2.0,
                        provenance={"source": _OVERLAY_SOURCE},
                        evidence={"tier": "derived", "derived_via": via, "access": via, "permission_derivation": proofs[resource_id]},
                    )
                )
                self.edges_added += 1
            self._emit_escalation(principal, escalated, set(assumed))
        return self._result()

    def _result(self) -> dict[str, object]:
        # Inventory privilege estimates and policy attachments are not evaluated resource grants.
        unverified = sum(
            1
            for node in self.principals
            if node.attributes.get("source") == "cloud-inventory"
            and node.attributes.get("cloud_provider") == "aws"
            and node.id not in self.direct_access
            and (node.id in self.attached_policy_nodes or node.attributes.get("privilege_level") in ("admin", "write", "read", "read_only"))
        )
        reason_codes = tuple(
            code
            for code, limited in (
                ("aws_resource_grants_unverified", unverified > 0),
                ("permission_depth_limit", self.depth_limited),
                ("permission_witness_limit", self.witness_limited),
                ("incomplete_source_graph", self.input_limited),
                ("invalid_permission_validity", self.invalid_validity > 0),
                ("excluded_authority_evidence", self.excluded_evidence > 0),
            )
            if limited
        )
        reason_codes += tuple(sorted(self.budget.reasons))
        self.graph.analysis_status[_ANALYZER] = GraphAnalysisStatus(
            status=GraphAnalysisState.LIMITED if reason_codes else GraphAnalysisState.COMPLETE,
            reason_codes=reason_codes,
            limits=self.limits,
            observed={
                "principal_count": len(self.principals),
                **({"aws_principals_without_resource_grants": unverified} if unverified else {}),
                "edge_visits": self.budget.visits,
                "incomplete_principals": self.budget.incomplete,
                "has_permission_edges": self.edges_added,
                "privilege_escalations": self.escalations,
                "admin_principals": len(self.admin_principals),
                "conditional_admin_principals": len(self.conditional_admin_principals),
                "inactive_source_edges": self.inactive_edges,
                "invalid_source_validity": self.invalid_validity,
                "excluded_authority_evidence": self.excluded_evidence,
            },
        )
        return {
            "has_permission_edges": self.edges_added,
            "privilege_escalations": self.escalations,
            "admin_principals": len(self.admin_principals),
            "conditional_admin_principals": len(self.conditional_admin_principals),
            "admin_via_evaluation": self.admin_via_evaluation,
            "admin_via_scanner": self.admin_via_scanner,
            "admin_via_heuristic": self.admin_via_heuristic,
        }
