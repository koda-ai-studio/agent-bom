"""AI agent → the identity it runs as → the data that identity can reach.

An agent bound to a cloud identity inherits that identity's standing access.
Along recorded edges only, this derives:

    agent --assumes / authenticates_as--> role / service account / principal
          [--inherits / assumes--> role] --can_access / has_permission--> data

The target must be a data store or a resource recorded as sensitive or a crown
jewel. When the agent's own content (packages, images) carries applicable
vulnerabilities the path is ranked and worded exactly like a workload pivot;
otherwise it is a standing-access path that stays structural until hop
receipts qualify it.

Cost: one pass over agent nodes, each agent's out-edges, and each distinct
identity's out-edges (plus one inherited hop) once, memoized across agents:
O(agents + edges visited), never a per-agent scan of the graph. Fan-out is
capped per identity and per run.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from agent_bom.cloud.normalization import coerce_truthy
from agent_bom.graph.analysis import GraphAnalysisState, GraphAnalysisStatus
from agent_bom.graph.attack_path_fusion import has_sensitive_data_label
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType
from agent_bom.graph.workload_pivot_paths import (
    MAX_TARGETS_PER_IDENTITY,
    _Foothold,
    _foothold,
    _reach,
    _risk,
    cap_reasons,
    cve_list,
    identity_bindings,
    verdict_of,
)

E, R = EntityType, RelationshipType
ANALYZER = "agent_identity_reach_paths"
MAX_PATHS = 500
STANDING_REACH_RISK = 40.0
SENSITIVE_TARGET_BOOST = 8.0
_BINDINGS = frozenset({R.ASSUMES.value, R.AUTHENTICATES_AS.value})
_Tail = tuple[list[str], list[str]]


def _sensitive(node: UnifiedNode) -> bool:
    attrs = node.attributes
    risk_context = attrs.get("risk_context")
    return bool(
        has_sensitive_data_label(attrs.get("data_sensitivity"))
        or attrs.get("data_regulatory_frameworks")
        or coerce_truthy(attrs.get("crown_jewel"))
        or (isinstance(risk_context, Mapping) and coerce_truthy(risk_context.get("crown_jewel")))
    )


def _is_data_target(node: UnifiedNode | None) -> bool:
    return node is not None and (node.entity_type == E.DATA_STORE or _sensitive(node))


def _agent_risk(foothold: _Foothold, target: UnifiedNode | None) -> float:
    base = _risk(foothold, target) if foothold.vuln_ids else STANDING_REACH_RISK
    boost = SENSITIVE_TARGET_BOOST if target is not None and _sensitive(target) else 0.0
    return round(min(100.0, base + boost), 2)


def _summary(agent: UnifiedNode, identity: str, rel: str, target: UnifiedNode | None, foothold: _Foothold) -> str:
    target_label = target.label if target is not None else "its target"
    binding = "assumes" if rel == R.ASSUMES.value else "authenticates as"
    if foothold.vuln_ids:
        return f"Exploiting {cve_list(foothold)} in {agent.label} lets an attacker act as {identity} and reach {target_label}."
    return f"{agent.label} {binding} {identity}, which has recorded access to {target_label}; this is standing access, not observed use."


def _path(graph: UnifiedGraph, agent: UnifiedNode, identity: str, rel: str, tail: _Tail, foothold: _Foothold) -> AttackPath:
    hops = [agent.id, identity, *tail[0]]
    target = graph.nodes.get(hops[-1])
    identity_label = graph.nodes[identity].label if identity in graph.nodes else identity
    verdict, basis = verdict_of(foothold) if foothold.vuln_ids else ("unknown", [])
    return AttackPath(
        source=agent.id,
        target=hops[-1],
        hops=hops,
        edges=[rel, *tail[1]],
        composite_risk=_agent_risk(foothold, target),
        summary=_summary(agent, identity_label, rel, target, foothold),
        vuln_ids=sorted(foothold.vuln_ids),
        reachability=verdict,
        reachability_basis=basis,
    )


def _record_status(graph: UnifiedGraph, paths: int, agents: int, capped: bool, truncated: int) -> None:
    reasons = cap_reasons(capped, truncated)
    graph.analysis_status[ANALYZER] = GraphAnalysisStatus(
        status=GraphAnalysisState.LIMITED if reasons else GraphAnalysisState.COMPLETE,
        reason_codes=reasons,
        limits={"max_paths": MAX_PATHS, "max_targets_per_identity": MAX_TARGETS_PER_IDENTITY},
        observed={"paths": paths, "agents_with_identity_reach": agents, "identities_over_target_cap": truncated},
    )


def agent_identity_reach_paths(graph: UnifiedGraph, outgoing: Mapping[str, list[UnifiedEdge]]) -> list[AttackPath]:
    paths: list[AttackPath] = []
    reach_by_identity: dict[str, tuple[list[_Tail], bool]] = {}
    agents = 0

    def accept(node_id: str) -> bool:
        return _is_data_target(graph.nodes.get(node_id))

    for agent in sorted(graph.iter_nodes_by_type(E.AGENT), key=lambda n: n.id):
        bindings = identity_bindings(graph, agent.id, outgoing, _BINDINGS)
        reach = [
            (identity, rel, tail) for identity, rel in bindings for tail in _cached_reach(identity, outgoing, accept, reach_by_identity)
        ]
        if not reach:
            continue
        agents += 1
        foothold = _foothold(graph, agent.id, outgoing)
        for identity, rel, tail in reach:
            if len(paths) >= MAX_PATHS:
                _record_status(graph, len(paths), agents, capped=True, truncated=_truncated(reach_by_identity))
                return paths
            paths.append(_path(graph, agent, identity, rel, tail, foothold))
    _record_status(graph, len(paths), agents, capped=False, truncated=_truncated(reach_by_identity))
    return paths


def _truncated(reach_by_identity: Mapping[str, tuple[list[_Tail], bool]]) -> int:
    return sum(1 for _tails, cut in reach_by_identity.values() if cut)


def _cached_reach(
    identity: str, outgoing: Mapping[str, list[UnifiedEdge]], accept: Callable[[str], bool], cache: dict[str, tuple[list[_Tail], bool]]
) -> list[_Tail]:
    if identity not in cache:
        cache[identity] = _reach(identity, outgoing, accept)
    return cache[identity][0]
