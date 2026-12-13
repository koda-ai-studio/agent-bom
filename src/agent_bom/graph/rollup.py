"""Estate-scale graph roll-up — collapse the CONTAINS hierarchy into a small,
readable top-level view with on-demand drill-down.

Past a few hundred nodes the raw topology graph is an unreadable hairball. The
estate is, however, organised as a containment tree (``CONTAINS`` edges:
org → account/folder/project → app → resource). This module rolls the graph up
along that tree so a 1000+ node estate renders as a handful of top-level
container nodes, each carrying aggregate child counts, worst-severity, a
per-severity histogram, and exposure / toxic-combination flags propagated from
every descendant. The UI then drills down one level at a time
(:func:`drill_down`) instead of loading everything at once.

Everything here is a *pure read* over an existing :class:`UnifiedGraph`:
deterministic (sorted, stable ordering), bounded, and side-effect free — the
source graph is never mutated. This is the backend that the UI graph-navigation
follow-up consumes.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Optional

from agent_bom.cloud.normalization import coerce_truthy
from agent_bom.core.severity import OCSF_SEVERITY_NAMES, SEVERITY_BUCKETS_WORST_FIRST, SEVERITY_RANK
from agent_bom.graph.completeness import graph_completeness
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.path_derivation import _node_type_value
from agent_bom.graph.provider_inheritance import provider_fields as _provider_fields
from agent_bom.graph.rollup_aggregate import RollupAggregate, ScopeAggregates, _histogram, aggregate_count_metadata
from agent_bom.graph.rollup_aggregate import orphan_summary as _orphan_summary
from agent_bom.graph.rollup_edges import combine_reasons as _combine_reasons
from agent_bom.graph.rollup_edges import cross_container_edge_rows, edge_projection
from agent_bom.graph.rollup_edges import descendants as _descendants
from agent_bom.graph.rollup_edges import edge_count_metadata as _edge_count_metadata
from agent_bom.graph.rollup_issues import ISSUE_SEVERITY_BASIS, FindingFacts, IssueTally, build_finding_index
from agent_bom.graph.rollup_parents import drop_fallback_provider_parents, drop_redundant_parents
from agent_bom.graph.semantic_layer import node_payload, semantic_layer
from agent_bom.graph.types import EntityType, RelationshipType

# Severity buckets reported in every roll-up histogram, worst → least.
_SEVERITY_ORDER: tuple[str, ...] = SEVERITY_BUCKETS_WORST_FIRST

# A flat estate (no CONTAINS tree) surfaces every node as its own orphan entry.
# Emitting one entry per node makes the roll-up body grow O(nodes) — hundreds of
# thousands of single-node entries, a 170MB+ response at 500k. Surface only the
# highest-risk orphans individually and fold the long tail into an aggregate
# ``orphan_summary`` so nothing silently disappears from the view.
_MAX_TOP_LEVEL_ORPHANS: int = 200

# Estate containment edges: org/account/resource trees use CONTAINS; cloud
# inventory emits account→resource as OWNS; legacy graphs may use HOSTS-only.
_CONTAINMENT_RELS: frozenset[str] = frozenset({RelationshipType.CONTAINS.value})

# Operational edges that roll up like CONTAINS when they link an account to a
# cloud resource (inventory uses OWNS; some legacy paths use HOSTS).
_ACCOUNT_RESOURCE_CONTAINMENT_RELS: frozenset[str] = frozenset({RelationshipType.HOSTS.value, RelationshipType.OWNS.value})
_ACCOUNT_RESOURCE_CONTAINMENT_SOURCES: frozenset[str] = frozenset({EntityType.ACCOUNT.value})
_ACCOUNT_RESOURCE_CONTAINMENT_TARGETS: frozenset[str] = frozenset({EntityType.CLOUD_RESOURCE.value})

# Ownership the estate records without a CONTAINS edge, typed by both ends:
# a provider hosts its organizations and accounts, an organization or account
# owns what the contract lets it own (identities, guardrail policies, data
# stores, gateways), and a storage resource holds the data store companion
# projected for it. Without these the provider, the account's identities and
# every bucket's data store surfaced as unconnected top-level entries.
_ESTATE_TYPED_CONTAINMENT_SOURCES: dict[str, frozenset[str]] = {
    RelationshipType.HOSTS.value: frozenset({EntityType.PROVIDER.value}),
    RelationshipType.OWNS.value: frozenset({EntityType.ORG.value, EntityType.ACCOUNT.value}),
    RelationshipType.STORES.value: frozenset({EntityType.CLOUD_RESOURCE.value}),
}
_ESTATE_TYPED_CONTAINMENT_TARGETS: dict[str, Optional[frozenset[str]]] = {
    RelationshipType.HOSTS.value: frozenset({EntityType.ORG.value, EntityType.ACCOUNT.value}),
    # Any target the relationship contract admits for an org/account owner.
    RelationshipType.OWNS.value: None,
    RelationshipType.STORES.value: frozenset({EntityType.DATA_STORE.value}),
}

# Agent-stack containment (no cloud tree): agent -> servers -> packages, tools, credentials; a package or
# VM instance owns its vulnerabilities. Typed by endpoint so an unrelated USES / DEPENDS_ON edge never parents.
_AGENT_STACK_CONTAINMENT: frozenset[tuple[str, str, str]] = frozenset(
    {
        # The endpoint overlay binds agents by exact source ID. This is inventory membership only.
        (RelationshipType.HOSTS.value, EntityType.FLEET.value, EntityType.AGENT.value),
        (RelationshipType.USES.value, EntityType.AGENT.value, EntityType.SERVER.value),
        (RelationshipType.USES.value, EntityType.AGENT.value, EntityType.RESOURCE.value),
        (RelationshipType.DEPENDS_ON.value, EntityType.RESOURCE.value, EntityType.PACKAGE.value),
        (RelationshipType.EXPOSES_CRED.value, EntityType.RESOURCE.value, EntityType.CREDENTIAL.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.AGENT.value, EntityType.MISCONFIGURATION.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.SERVER.value, EntityType.MISCONFIGURATION.value),
        (RelationshipType.DEPENDS_ON.value, EntityType.SERVER.value, EntityType.PACKAGE.value),
        # A workload counts what its image ships: packages it depends on directly, and the image it
        # runs (Kubernetes records depends_on; an image-digest match records runs).
        (RelationshipType.DEPENDS_ON.value, EntityType.CONTAINER.value, EntityType.PACKAGE.value),
        (RelationshipType.DEPENDS_ON.value, EntityType.CONTAINER.value, EntityType.CONTAINER.value),
        (RelationshipType.RUNS.value, EntityType.CONTAINER.value, EntityType.CONTAINER.value),
        (RelationshipType.DEPENDS_ON.value, EntityType.PACKAGE.value, EntityType.PACKAGE.value),
        (RelationshipType.PROVIDES_TOOL.value, EntityType.SERVER.value, EntityType.TOOL.value),
        (RelationshipType.EXPOSES_CRED.value, EntityType.SERVER.value, EntityType.CREDENTIAL.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.PACKAGE.value, EntityType.VULNERABILITY.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.SERVER.value, EntityType.VULNERABILITY.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.CLOUD_RESOURCE.value, EntityType.VULNERABILITY.value),
        (RelationshipType.VULNERABLE_TO.value, EntityType.CLOUD_RESOURCE.value, EntityType.MISCONFIGURATION.value),
        (RelationshipType.EXHIBITS_DRIFT.value, EntityType.AGENT.value, EntityType.DRIFT_INCIDENT.value),
    }
)
_AGENT_STACK_RELS: frozenset[str] = frozenset(rel for rel, _source, _target in _AGENT_STACK_CONTAINMENT)

# The relationships a caller must fetch to answer a roll-up. Derived from the
# two sets above rather than restated, so a containment relationship added here
# cannot leave the loader/traversal fetching a narrower set and silently
# dropping children out of every drill-down.
ROLLUP_CONTAINMENT_RELATIONSHIPS: frozenset[str] = _CONTAINMENT_RELS | _ACCOUNT_RESOURCE_CONTAINMENT_RELS
ROLLUP_CONTAINMENT_RELATIONSHIP_TYPES: frozenset[RelationshipType] = frozenset(
    RelationshipType(value) for value in ROLLUP_CONTAINMENT_RELATIONSHIPS
)
# What a drill-down subtree walk follows: estate containment plus the agent
# stack. Kept apart from ROLLUP_CONTAINMENT_RELATIONSHIPS, whose untyped
# consumers (page ancestor context) must not treat every USES edge as a parent.
ROLLUP_SUBTREE_RELATIONSHIP_TYPES: frozenset[RelationshipType] = ROLLUP_CONTAINMENT_RELATIONSHIP_TYPES | frozenset(
    RelationshipType(value) for value in (*_AGENT_STACK_RELS, *_ESTATE_TYPED_CONTAINMENT_SOURCES)
)

# What a roll-up must *fetch*, which is not what it walks. The containment set
# above builds the tree; ``cross_container_edges`` then aggregates the edges
# that are NOT in it, so a fetch narrowed to containment starves exactly the
# relationships the collapsed view draws. Spelled out as every relationship
# rather than passed as "no filter" because "no filter" also pulls attack paths
# and interaction risks, which no roll-up reads.
ROLLUP_RELATIONSHIPS: frozenset[str] = frozenset(rel.value for rel in RelationshipType)

# Container entity types form the readable top-level scaffold of the estate.
# A node of one of these types is a candidate roll-up container; everything else
# is a leaf that aggregates into its nearest container ancestor.
_CONTAINER_TYPES: frozenset[str] = frozenset(
    {
        EntityType.ORG.value,
        EntityType.ACCOUNT.value,
        EntityType.PROVIDER.value,
        EntityType.ENVIRONMENT.value,
        EntityType.FLEET.value,
        EntityType.CLUSTER.value,
        EntityType.APPLICATION.value,
        EntityType.SERVER.value,
        EntityType.CONTAINER.value,
        EntityType.CLOUD_RESOURCE.value,
        # A directory is a CODE-layer container: the repo folder tree collapses
        # along its CONTAINS edges (repo root → sub-directory → file) exactly the
        # way the cloud org → account → resource hierarchy does, so a deep
        # source tree renders as a handful of top-level folders with drill-down.
        EntityType.DIRECTORY.value,
    }
)

# Attributes that mark a node (or a descendant rolled up into a container) as
# internet-exposed. Only an explicit positive flag marks the container as exposed.
_EXPOSED_ATTRS: tuple[str, ...] = (
    "internet_exposed",
    "toxic_exposed_vulnerable",
    "toxic_exposed_sensitive",
)

# Attributes that mark a node as part of a toxic combination (stacked risk).
_TOXIC_ATTRS: tuple[str, ...] = (
    "toxic_exposed_vulnerable",
    "toxic_exposed_sensitive",
)


def _source_total_nodes(graph: UnifiedGraph) -> int:
    """Estate node count BEFORE any load-time bound, falling back to what loaded."""
    return graph.completeness.total_nodes or len(graph.nodes)


def _severity_bucket(node: UnifiedNode) -> str:
    return _bucket_for(node.severity or "")


def _bucket_for(severity: str) -> str:
    sev = severity.lower()
    if sev in {"informational"}:
        return "info"
    if sev in _SEVERITY_ORDER:
        return sev
    return "none"


def _is_exposed(node: UnifiedNode) -> bool:
    attrs = node.attributes or {}
    context = attrs.get("risk_context")
    # The risk-context verdict folds every provider spelling (``publicly_accessible``, ``is_public``, ...).
    if isinstance(context, dict) and context.get("internet_exposed") is True:
        return True
    return bool(attrs) and any(coerce_truthy(attrs[key]) for key in _EXPOSED_ATTRS if key in attrs)


def _is_toxic(node: UnifiedNode) -> bool:
    attrs = node.attributes or {}
    return bool(attrs) and any(coerce_truthy(attrs[key]) for key in _TOXIC_ATTRS if key in attrs)


def _issue_histogram(tally: IssueTally) -> dict[str, int]:
    counts: Counter[str] = Counter(_bucket_for(sev) for sev in tally.severities())
    return _histogram(counts)


@dataclass(slots=True)
class RollupContainer:
    """A top-level (or drilled-into) container node carrying its roll-up."""

    id: str
    label: str
    entity_type: str
    severity: str
    is_container: bool
    has_children: bool
    direct_child_count: int
    aggregate: RollupAggregate
    context: dict[str, str] = field(default_factory=dict)
    cloud_provider: str = ""
    cloud_provider_basis: str = ""
    semantic_layer: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "entity_type": self.entity_type,
            "semantic_layer": self.semantic_layer,
            "severity": self.severity,
            "is_container": self.is_container,
            "has_children": self.has_children,
            "direct_child_count": self.direct_child_count,
            "aggregate": self.aggregate.to_dict(),
            "context": self.context,
            "cloud_provider": self.cloud_provider,
            "cloud_provider_basis": self.cloud_provider_basis,
        }


def _instance_context(node: UnifiedNode, graph: UnifiedGraph) -> dict[str, str]:
    """Project only instance-location fields, never arbitrary attributes/tags."""
    attrs = node.attributes or {}
    tags = attrs.get("tags")
    tags = tags if isinstance(tags, dict) else {}
    context: dict[str, str] = {}
    for label, keys in (
        ("workload", ("workload_id", "workload_name", "server_name")),
        ("image", ("container_image", "image_name")),
        ("environment", ("environment",)),
        ("account", ("account_id", "account_scope")),
    ):
        for key in keys:
            value = attrs.get(key) or tags.get(key)
            if isinstance(value, str) and value.strip():
                linked = graph.nodes.get(value)
                context[label] = (linked.label if linked else value)[:512]
                break
    return context


def _entry(
    node: UnifiedNode, graph: UnifiedGraph, children: dict[str, list[str]], aggregate: RollupAggregate, *, is_container: bool | None = None
) -> RollupContainer:
    direct = children.get(node.id, [])
    return RollupContainer(
        id=node.id,
        label=node.label,
        entity_type=_node_type_value(node),
        severity=node.severity or "",
        is_container=_container_for(node, children) if is_container is None else is_container,
        has_children=bool(direct),
        direct_child_count=len(direct),
        aggregate=aggregate,
        context=_instance_context(node, graph),
        semantic_layer=semantic_layer(node),
        **_provider_fields(node),
    )


@dataclass(slots=True)
class RollupFilters:
    """Optional pre-roll-up filters that focus the view on risk.

    Filters are applied to *descendants* before aggregation: a container is kept
    if any descendant survives the filter (so risk is never hidden behind an
    empty container), and its aggregates count only the surviving descendants.
    """

    min_severity: str = ""
    exposed_only: bool = False
    toxic_only: bool = False

    def active(self) -> bool:
        return bool(self.min_severity) or self.exposed_only or self.toxic_only

    def matches(self, node: UnifiedNode) -> bool:
        if self.min_severity:
            min_rank = SEVERITY_RANK.get(self.min_severity.lower(), 0)
            if SEVERITY_RANK.get((node.severity or "").lower(), 0) < min_rank:
                return False
        if self.exposed_only and not _is_exposed(node):
            return False
        if self.toxic_only and not _is_toxic(node):
            return False
        return True


def _edge_is_containment(graph: UnifiedGraph, edge: Any) -> bool:
    rel = edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)
    if rel in _CONTAINMENT_RELS:
        return True
    if rel not in _ACCOUNT_RESOURCE_CONTAINMENT_RELS and rel not in _AGENT_STACK_RELS and rel not in _ESTATE_TYPED_CONTAINMENT_SOURCES:
        return False
    source = graph.nodes.get(edge.source)
    target = graph.nodes.get(edge.target)
    if source is None or target is None:
        return False
    if (rel, _node_type_value(source), _node_type_value(target)) in _AGENT_STACK_CONTAINMENT:
        return True
    if _node_type_value(source) in _ESTATE_TYPED_CONTAINMENT_SOURCES.get(rel, frozenset()):
        targets = _ESTATE_TYPED_CONTAINMENT_TARGETS[rel]
        if targets is None or _node_type_value(target) in targets:
            return True
    if rel not in _ACCOUNT_RESOURCE_CONTAINMENT_RELS:
        return False
    return (
        _node_type_value(source) in _ACCOUNT_RESOURCE_CONTAINMENT_SOURCES
        and _node_type_value(target) in _ACCOUNT_RESOURCE_CONTAINMENT_TARGETS
    )


def _containment_flags(graph: UnifiedGraph) -> list[bool]:
    """Classify every edge once; the tree build and the edge projection share it."""
    return [_edge_is_containment(graph, edge) for edge in graph.edges]


def _contains_children(graph: UnifiedGraph, flags: Optional[Sequence[bool]] = None) -> dict[str, list[str]]:
    """Map container_id -> sorted direct containment children (deterministic).

    Walks ``CONTAINS`` and account→``CLOUD_RESOURCE`` ``HOSTS``/``OWNS`` edges
    so cloud resources roll up under their account even when inventory emits
    ``OWNS`` instead of ``CONTAINS``.
    Self-loops are ignored. Children are de-duplicated and sorted by id so the
    output is stable across runs regardless of edge insertion order. A parent
    that is also an ancestor of another of the child's parents is dropped, so a
    child is listed under its nearest scope only; descendant sets are unchanged.
    """
    children: dict[str, set[str]] = defaultdict(set)
    flags = _containment_flags(graph) if flags is None else flags
    for edge, contained in zip(graph.edges, flags):
        if not contained:
            continue
        if edge.source == edge.target:
            continue
        if edge.source not in graph.nodes or edge.target not in graph.nodes:
            continue
        children[edge.source].add(edge.target)
    drop_fallback_provider_parents(graph, children)
    drop_redundant_parents(children)
    return {parent: sorted(kids) for parent, kids in children.items() if kids}


def _contains_parents(children: dict[str, list[str]]) -> dict[str, set[str]]:
    parents: dict[str, set[str]] = defaultdict(set)
    for parent, kids in children.items():
        for kid in kids:
            parents[kid].add(parent)
    return parents


def _roots(graph: UnifiedGraph, children: dict[str, list[str]], parents: dict[str, set[str]]) -> list[str]:
    """Top-level CONTAINS roots: nodes with children but no CONTAINS parent.

    Cycle-safe: if every node in a CONTAINS cycle has a parent (so there is no
    natural root), the lowest-id member is promoted to a root so the component
    still renders rather than vanishing.
    """
    roots = [nid for nid in children if not parents.get(nid)]
    if roots:
        return sorted(roots)
    # Degenerate: containment forms cycles with no acyclic root. Promote the
    # lowest-id container so the estate still has a stable entry point.
    if children:
        return [min(children)]
    return []


def containment_descendants(graph: UnifiedGraph, root: str) -> list[str]:
    """Typed containment descendants of *root*, as the roll-up defines them."""
    return _descendants(root, _contains_children(graph))


# Per-node roll-up facts: (type, severity bucket, rank, exposed, toxic, open-finding keys or None).
_NodeFact = tuple[str, str, int, bool, bool, Optional[FindingFacts]]


def _node_facts(graph: UnifiedGraph, suppressed: frozenset[str] = frozenset()) -> dict[str, _NodeFact]:
    """Derive each node's roll-up facts once; nested scopes revisit a node many times.

    ``suppressed`` (the roll-up's ``suppressed_finding_ids``) names occurrences an
    approved exception suppresses now; they count as no open finding in any scope.
    """
    findings = build_finding_index(graph, suppressed)
    return {
        nid: (
            _node_type_value(node),
            _severity_bucket(node),
            SEVERITY_RANK.get((node.severity or "").lower(), 0),
            _is_exposed(node),
            _is_toxic(node),
            findings.get(nid),
        )
        for nid, node in graph.nodes.items()
    }


def _aggregate(
    descendant_ids: list[str],
    graph: UnifiedGraph,
    *,
    filters: Optional[RollupFilters] = None,
    memberships: Optional[Counter[str]] = None,
    facts: Optional[dict[str, _NodeFact]] = None,
    scope_root: Optional[str] = None,
    occurrence_memberships: Optional[Counter[str]] = None,
) -> RollupAggregate:
    """Aggregate ``descendant_ids``; under ``scope_root`` a shared finding counts only its in-scope holders."""
    agg = RollupAggregate()
    scope = None if scope_root is None else {scope_root, *descendant_ids}
    severity_counts: dict[str, int] = defaultdict(int)
    by_type: dict[str, int] = defaultdict(int)
    tally = IssueTally()
    node_facts = facts if facts is not None else _node_facts(graph)
    active_filters = filters if filters is not None and filters.active() else None
    for nid in descendant_ids:
        node = graph.nodes.get(nid)
        if node is None:
            continue
        if active_filters is not None and not active_filters.matches(node):
            continue
        entity_type, bucket, rank, exposed, toxic, finding = node_facts[nid]
        agg.descendant_count += 1
        if memberships is not None:
            memberships[nid] += 1
        by_type[entity_type] += 1
        severity_counts[bucket] += 1
        issues, occurrences = finding.scoped(scope) if finding is not None else ((), ())
        if occurrences:
            tally.add(node, issues, occurrences)
        if rank > agg.worst_severity_rank:
            agg.worst_severity_rank = rank
            agg.worst_severity = bucket
        if exposed:
            agg.internet_exposed = True
            agg.exposed_count += 1
        if toxic:
            agg.toxic_combo = True
            agg.toxic_count += 1
    root = graph.nodes.get(scope_root) if scope_root is not None else None
    root_finding = node_facts[root.id][5] if root is not None and root.id in node_facts else None
    if root is not None and root_finding is not None and (active_filters is None or active_filters.matches(root)):
        # A finding shown as its own entry (an orphan check, a drilled-into
        # occurrence) is one of the scope's open findings, not a descendant.
        root_issues, root_occurrences = root_finding.scoped(scope)
        if root_occurrences:
            tally.add(root, root_issues, root_occurrences)
    agg.by_type = dict(by_type)
    agg.node_severity_counts = dict(severity_counts)
    agg.severity_counts = _issue_histogram(tally)
    agg.issue_count = tally.issue_count
    agg.finding_occurrence_count = tally.occurrences
    if occurrence_memberships is not None:
        occurrence_memberships.update(tally.occurrence_keys())
    return agg


def _container_for(node: UnifiedNode, child_map: dict[str, list[str]]) -> bool:
    return _node_type_value(node) in _CONTAINER_TYPES or bool(child_map.get(node.id))


def cross_container_edges(
    graph: UnifiedGraph,
    container_ids: Sequence[str],
    children: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Aggregate NON-containment edges into container-to-container relationships."""
    rows, _source_total, _connections = cross_container_edge_rows(graph, container_ids, children, _containment_flags(graph))
    return rows


def _edge_projection(
    graph: UnifiedGraph,
    entries: Sequence[dict[str, Any]],
    children: dict[str, list[str]],
    flags: Sequence[bool],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    return edge_projection(graph, entries, children, flags)


def rollup_view(
    graph: UnifiedGraph,
    *,
    filters: Optional[RollupFilters] = None,
    offset: int = 0,
    limit: Optional[int] = None,
    suppressed_finding_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Collapse the graph along CONTAINS into a small top-level container view.

    Returns top-level container roots, each carrying aggregate descendant
    counts, worst-severity, a per-severity histogram, and exposure / toxic
    flags rolled up from every descendant. An estate of thousands of nodes
    renders as a handful of account / app containers.

    ``offset``/``limit`` page the ranked top level the way drill-down pages
    children: ranking runs over every entry first, so pages are stable and
    disjoint, and ``pagination`` reports the whole ranked total.

    Deterministic and bounded; the source graph is never mutated.
    """
    flags = _containment_flags(graph)
    children = _contains_children(graph, flags)
    parents = _contains_parents(children)
    root_ids = _roots(graph, children, parents)
    facts = _node_facts(graph, suppressed_finding_ids)

    containers: list[RollupContainer] = []
    scoped = ScopeAggregates(_aggregate, graph=graph, filters=filters, facts=facts)
    rolled_up_ids: set[str] = set()
    for root_id in root_ids:
        node = graph.nodes.get(root_id)
        if node is None:
            continue
        descendants = _descendants(root_id, children)
        agg = scoped(descendants, scope_root=root_id)
        # When filters are active, drop containers whose descendants were all
        # filtered out — they carry no risk worth surfacing.
        if filters is not None and filters.active() and agg.descendant_count == 0 and not (filters.matches(node)):
            continue
        containers.append(_entry(node, graph, children, agg, is_container=True))
        rolled_up_ids.add(root_id)
        rolled_up_ids.update(descendants)

    # Nodes outside any CONTAINS tree (orphans / flat estates). Surface the
    # highest-risk orphans individually (bounded) and aggregate the rest into
    # ``orphan_summary`` so a flat 500k-node estate stays a small, readable body.
    orphan_ids = [
        nid
        for nid in sorted(graph.nodes)
        if nid not in rolled_up_ids and not (filters is not None and filters.active() and not filters.matches(graph.nodes[nid]))
    ]

    def _orphan_rank(nid: str) -> tuple[int, float, str]:
        node = graph.nodes[nid]
        return (
            -SEVERITY_RANK.get((node.severity or "").lower(), 0),
            -float(node.risk_score or 0.0),
            nid,
        )

    ranked_orphan_ids = sorted(orphan_ids, key=_orphan_rank)
    shown_orphan_ids = ranked_orphan_ids[:_MAX_TOP_LEVEL_ORPHANS]
    truncated_orphan_ids = ranked_orphan_ids[_MAX_TOP_LEVEL_ORPHANS:]
    orphans: list[RollupContainer] = []
    for nid in shown_orphan_ids:
        node = graph.nodes[nid]
        orphans.append(_entry(node, graph, children, scoped(_descendants(nid, children), scope_root=nid)))

    top_level = containers + orphans
    top_level.sort(
        key=lambda c: (
            -max(c.aggregate.worst_severity_rank, SEVERITY_RANK.get(c.severity.lower(), 0)),
            -c.aggregate.descendant_count,
            c.id,
        )
    )

    # Node-level aggregate over every orphan (matching nodes only), plus a
    # bounded per-item sample of the truncated tail for drill-in.
    orphan_agg = _aggregate(orphan_ids, graph, filters=filters, facts=facts)
    # Every finding in the loaded graph, roots and orphans included: the
    # number that reconciles with the tenant's open-issue total.
    estate_agg = _aggregate(list(graph.nodes), graph, filters=filters, facts=facts)
    orphan_summary = _orphan_summary(graph, orphan_agg, total=len(orphan_ids), shown=len(orphans), truncated_ids=truncated_orphan_ids)

    page = top_level[offset : None if limit is None else offset + limit]
    page_cut = len(page) < len(top_level)
    top_level_rows = [c.to_dict() for c in page]
    relationship_edges, edge_count_metadata = _edge_projection(graph, top_level_rows, children, flags)

    return {
        "scan_id": graph.scan_id,
        "tenant_id": graph.tenant_id,
        "created_at": graph.created_at,
        "mode": "rollup",
        "filters": _filters_dict(filters),
        "top_level": top_level_rows,
        # Container-to-container relationships, so the collapsed view renders as
        # a graph rather than a grid of disconnected cards. Containment is
        # excluded: it is the nesting the roll-up already expresses.
        "edges": relationship_edges,
        "edge_count_metadata": edge_count_metadata,
        "aggregate_count_metadata": scoped.metadata(graph, [entry.id for entry in page], len(top_level), children),
        "orphan_summary": orphan_summary,
        "summary": {
            "total_nodes": len(graph.nodes),
            # What the estate held before the loader bounded it. Equal to
            # total_nodes on an unbounded load; strictly larger otherwise, and
            # the number a reader must see before treating this as the estate.
            "total_nodes_source": _source_total_nodes(graph),
            "total_edges": len(graph.edges),
            "top_level_count": len(top_level),
            "returned_top_level_count": len(page),
            "container_count": len(containers),
            "orphan_count": len(orphan_ids),
            "orphan_shown_count": len(orphans),
            "orphan_truncated_count": len(truncated_orphan_ids),
            "issue_severity_counts": _histogram(estate_agg.severity_counts),
            "issue_count": estate_agg.issue_count,
            "finding_occurrence_count": estate_agg.finding_occurrence_count,
            "severity_basis": ISSUE_SEVERITY_BASIS,
        },
        "pagination": _page_meta(offset=offset, limit=limit, returned=len(page), total=len(top_level)),
        # Three independent cuts: the loader's node budget (recorded on the
        # source graph), this top-level page, and the orphan limit. Any one
        # makes the view non-exhaustive; all fold into one honest verdict.
        "completeness": graph_completeness(
            returned=len(page),
            total=len(containers) + len(orphan_ids),
            truncated=page_cut or bool(truncated_orphan_ids) or graph.completeness.truncated,
            reason=_combine_reasons(
                graph.completeness.reason if graph.completeness.truncated else "",
                "top_level_page_limit" if page_cut else "",
                "orphan_limit" if truncated_orphan_ids else "",
            ),
        ),
    }


def drill_down(
    graph: UnifiedGraph,
    node_id: str,
    *,
    filters: Optional[RollupFilters] = None,
    offset: int = 0,
    limit: Optional[int] = None,
    suppressed_finding_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Return one ranked page of direct containment children.

    Each entry aggregates its filtered descendants. All matching children are
    ranked before paging; count metadata describes only the returned page.
    """
    offset = max(0, offset)
    if node_id not in graph.nodes:
        return {
            "scan_id": graph.scan_id,
            "tenant_id": graph.tenant_id,
            "created_at": graph.created_at,
            "mode": "drilldown",
            "node": None,
            "filters": _filters_dict(filters),
            "children": [],
            "edges": [],
            "edge_count_metadata": _edge_count_metadata(graph, returned=0, source_total=0),
            "aggregate_count_metadata": aggregate_count_metadata(graph, Counter()),
            "summary": {"direct_child_count": 0, "returned_child_count": 0},
            "pagination": _page_meta(offset=offset, limit=limit, returned=0, total=0),
            # "Not in this graph" over a bounded snapshot may only mean "never
            # loaded" — say which, rather than implying the node does not exist.
            "completeness": graph_completeness(
                returned=0,
                total=0,
                truncated=graph.completeness.truncated,
                reason=graph.completeness.reason if graph.completeness.truncated else "",
            ),
        }

    children = _contains_children(graph, flags := _containment_flags(graph))
    direct = children.get(node_id, [])
    parent = graph.nodes[node_id]
    child_entries: list[RollupContainer] = []
    scoped = ScopeAggregates(_aggregate, graph=graph, filters=filters, facts=_node_facts(graph, suppressed_finding_ids))
    for child_id in direct:
        child = graph.nodes.get(child_id)
        if child is None:
            continue
        agg = scoped(_descendants(child_id, children), scope_root=child_id)
        if filters is not None and filters.active() and agg.descendant_count == 0 and not filters.matches(child):
            continue
        child_entries.append(_entry(child, graph, children, agg))

    child_entries.sort(key=lambda c: (-c.aggregate.worst_severity_rank, -c.aggregate.descendant_count, c.id))
    matching_total = len(child_entries)
    page = child_entries[offset : None if limit is None else offset + limit]
    page_cut = len(page) < matching_total
    page_rows = [c.to_dict() for c in page]
    relationship_edges, edge_count_metadata = _edge_projection(graph, page_rows, children, flags)

    return {
        "scan_id": graph.scan_id,
        "tenant_id": graph.tenant_id,
        "created_at": graph.created_at,
        "mode": "drilldown",
        "node": {
            "id": parent.id,
            "label": parent.label,
            "entity_type": _node_type_value(parent),
            "semantic_layer": semantic_layer(parent),
            "severity": parent.severity or "",
            **_provider_fields(parent),
        },
        "filters": _filters_dict(filters),
        "children": page_rows,
        # Same edges one level down. This is where they matter most: an org has
        # one root, so nothing crosses at the top, while its accounts reach each
        # other constantly.
        "edges": relationship_edges,
        "edge_count_metadata": edge_count_metadata,
        "aggregate_count_metadata": scoped.metadata(graph, [entry.id for entry in page], matching_total, children),
        "summary": {
            "direct_child_count": len(direct),
            "matching_child_count": matching_total,
            "returned_child_count": len(page),
        },
        "pagination": _page_meta(offset=offset, limit=limit, returned=len(page), total=matching_total),
        # A bounded load can have dropped children of this very node, so the
        # direct-child denominator is only a floor when the source was cut.
        "completeness": graph_completeness(
            returned=len(page),
            total=matching_total if page_cut else len(direct),
            truncated=graph.completeness.truncated or page_cut,
            reason=_combine_reasons(
                graph.completeness.reason if graph.completeness.truncated else "",
                "child_page_limit" if page_cut else "",
            ),
        ),
    }


def _page_meta(*, offset: int, limit: Optional[int], returned: int, total: int) -> dict[str, Any]:
    has_more = offset + returned < total
    return {
        "offset": offset,
        "limit": limit,
        "returned": returned,
        "total": total,
        "has_more": has_more,
        "next_offset": offset + returned if has_more else None,
    }


def attack_path_view(
    graph: UnifiedGraph,
    attack_paths: list[Any],
    *,
    filters: Optional[RollupFilters] = None,
    max_paths: int = 50,
) -> dict[str, Any]:
    """Attack-path-first readable view: the nodes/edges on materialised attack
    paths up front (the "what matters" view), with everything else collapsed
    into a small CONTAINS roll-up.

    *attack_paths* is the list of path-like objects (each exposing ``hops`` and
    ``edges``) the caller already materialised — this function does not derive
    paths, it only assembles the readable view around them.
    """
    ranked_all = sorted(
        attack_paths,
        key=lambda p: (getattr(p, "composite_risk", 0.0), len(getattr(p, "hops", []))),
        reverse=True,
    )
    ranked = ranked_all[: max(0, max_paths)]

    path_node_ids: list[str] = []
    seen_nodes: set[str] = set()
    for path in ranked:
        for hop in getattr(path, "hops", []):
            if hop in graph.nodes and hop not in seen_nodes:
                seen_nodes.add(hop)
                path_node_ids.append(hop)

    # Edges between any two on-path nodes (the readable subgraph the paths walk).
    path_edges: list[dict[str, Any]] = []
    seen_edge_keys: set[tuple[str, str, str]] = set()
    for edge in graph.edges:
        if edge.source in seen_nodes and edge.target in seen_nodes:
            rel = edge.relationship.value if isinstance(edge.relationship, RelationshipType) else str(edge.relationship)
            key = (edge.source, edge.target, rel)
            if key in seen_edge_keys:
                continue
            seen_edge_keys.add(key)
            path_edges.append(edge.to_dict())
    path_edges.sort(key=lambda e: (e["source"], e["target"], e["relationship"]))

    path_nodes = [node_payload(graph.nodes[nid]) for nid in path_node_ids]

    # Everything not on a path is collapsed into the standard CONTAINS roll-up so
    # the operator still has the estate context, just not the hairball.
    collapsed = rollup_view(graph, filters=filters)["top_level"]
    collapsed_off_path = [c for c in collapsed if c["id"] not in seen_nodes]

    paths_payload = [_attack_path_summary(path) for path in ranked]

    return {
        "scan_id": graph.scan_id,
        "tenant_id": graph.tenant_id,
        "created_at": graph.created_at,
        "mode": "attack_path",
        "filters": _filters_dict(filters),
        "attack_paths": paths_payload,
        "path_nodes": path_nodes,
        "path_edges": path_edges,
        "collapsed": collapsed_off_path,
        "summary": {
            "total_nodes": len(graph.nodes),
            "total_nodes_source": _source_total_nodes(graph),
            "path_count": len(paths_payload),
            "path_node_count": len(path_nodes),
            "path_edge_count": len(path_edges),
            "collapsed_count": len(collapsed_off_path),
        },
        # Paths are only as complete as the snapshot they were walked over: a
        # bounded load can have removed the hop that made a path exist.
        "completeness": graph_completeness(
            returned=len(ranked),
            total=len(ranked_all),
            truncated=len(ranked_all) > len(ranked) or graph.completeness.truncated,
            reason=_combine_reasons(
                graph.completeness.reason if graph.completeness.truncated else "",
                "path_limit" if len(ranked_all) > len(ranked) else "",
            ),
        ),
    }


def _attack_path_summary(path: Any) -> dict[str, Any]:
    return {
        "source": getattr(path, "source", ""),
        "target": getattr(path, "target", ""),
        "hops": list(getattr(path, "hops", [])),
        "composite_risk": getattr(path, "composite_risk", 0.0),
        "summary": getattr(path, "summary", ""),
    }


def _filters_dict(filters: Optional[RollupFilters]) -> dict[str, Any]:
    if filters is None:
        return {"min_severity": "", "exposed_only": False, "toxic_only": False}
    return {
        "min_severity": filters.min_severity,
        "exposed_only": filters.exposed_only,
        "toxic_only": filters.toxic_only,
    }


# Re-exported for callers that want the OCSF display name of a rolled-up bucket.
__all__ = ["ROLLUP_CONTAINMENT_RELATIONSHIPS", "ROLLUP_CONTAINMENT_RELATIONSHIP_TYPES", "ROLLUP_RELATIONSHIPS",
    "RollupAggregate", "RollupContainer", "RollupFilters", "attack_path_view", "drill_down", "rollup_view",
    "OCSF_SEVERITY_NAMES", "ROLLUP_SUBTREE_RELATIONSHIP_TYPES"]  # fmt: skip
