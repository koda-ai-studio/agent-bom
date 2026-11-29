"""Agent → identity it assumes → data that identity can reach, and parallel-edge path dedupe."""

from __future__ import annotations

import random

from agent_bom.graph.agent_identity_reach_paths import ANALYZER, agent_identity_reach_paths
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.path_derivation import _derived_attack_paths
from agent_bom.graph.path_unique import rank_unique_paths
from agent_bom.graph.types import EntityType, RelationshipType
from agent_bom.graph.workload_pivot_paths import MAX_TARGETS_PER_IDENTITY

E, R = EntityType, RelationshipType
AGENT = "agent:claims-triage"
ROLE = "aws:iam_role:000000000000:claims-reader"
STORE = "aws:bucket:000000000000:claims-archive"
SENSITIVE = "aws:instance:000000000000:phi-cache"
CLUSTER = "aws:eks:000000000000:batch"


def _node(node_id: str, entity_type: EntityType, **attributes: object) -> UnifiedNode:
    return UnifiedNode(id=node_id, entity_type=entity_type, label=node_id.rsplit(":", 1)[-1], attributes=dict(attributes))


def _outgoing(graph: UnifiedGraph) -> dict[str, list[UnifiedEdge]]:
    outgoing: dict[str, list[UnifiedEdge]] = {}
    for edge in graph.edges:
        outgoing.setdefault(edge.source, []).append(edge)
    return outgoing


def _graph(*, assumes_traversable: bool = True, edge_order_seed: int | None = None) -> UnifiedGraph:
    graph = UnifiedGraph(scan_id="s", tenant_id="tenant-a")
    for node in (
        _node(AGENT, E.AGENT),
        _node(ROLE, E.ROLE),
        _node(STORE, E.DATA_STORE, resource_type="bucket"),
        _node(SENSITIVE, E.CLOUD_RESOURCE, resource_type="instance", data_sensitivity="phi"),
        _node(CLUSTER, E.CLUSTER),
        _node("managed_identity:claims", E.MANAGED_IDENTITY),
        _node("aws:table:000000000000:members", E.DATA_STORE, resource_type="table", data_sensitivity="pii"),
    ):
        graph.add_node(node)
    edges = [
        UnifiedEdge(source=AGENT, target=ROLE, relationship=R.ASSUMES, traversable=assumes_traversable),
        UnifiedEdge(source=ROLE, target=STORE, relationship=R.CAN_ACCESS),
        UnifiedEdge(source=ROLE, target=SENSITIVE, relationship=R.HAS_PERMISSION),
        UnifiedEdge(source=ROLE, target=CLUSTER, relationship=R.CAN_ACCESS),
        UnifiedEdge(source=AGENT, target="managed_identity:claims", relationship=R.AUTHENTICATES_AS),
        UnifiedEdge(source="managed_identity:claims", target="aws:table:000000000000:members", relationship=R.CAN_ACCESS),
    ]
    if edge_order_seed is not None:
        random.Random(edge_order_seed).shuffle(edges)
    for edge in edges:
        graph.add_edge(edge)
    return graph


def _stored(graph: UnifiedGraph) -> set[tuple[str, str, str]]:
    return {(e.source, e.target, e.relationship.value) for e in graph.edges}


def test_agent_reaches_data_through_the_identity_it_assumes() -> None:
    graph = _graph()
    paths = agent_identity_reach_paths(graph, _outgoing(graph))
    chains = {(tuple(p.hops), tuple(p.edges)) for p in paths}
    assert chains == {
        ((AGENT, ROLE, STORE), ("assumes", "can_access")),
        ((AGENT, ROLE, SENSITIVE), ("assumes", "has_permission")),
        ((AGENT, "managed_identity:claims", "aws:table:000000000000:members"), ("authenticates_as", "can_access")),
    }
    stored = _stored(graph)
    for path in paths:
        assert path.source == AGENT and path.target == path.hops[-1]
        assert all((a, b, rel) in stored for a, b, rel in zip(path.hops, path.hops[1:], path.edges))
    by_target = {p.target: p for p in paths}
    assert by_target[SENSITIVE].composite_risk > by_target[STORE].composite_risk
    assert graph.analysis_status[ANALYZER].observed["paths"] == 3


def test_agent_reach_paths_reach_the_served_queue() -> None:
    served = _derived_attack_paths(_graph())
    agent_to_data = [p for p in served if p.source == AGENT and p.target in {STORE, SENSITIVE}]
    assert {tuple(p.hops) for p in agent_to_data} == {(AGENT, ROLE, STORE), (AGENT, ROLE, SENSITIVE)}


def test_non_traversable_identity_binding_starts_no_path() -> None:
    graph = _graph(assumes_traversable=False)
    paths = agent_identity_reach_paths(graph, _outgoing(graph))
    assert all(ROLE not in p.hops for p in paths)


def test_identity_reach_that_is_not_data_is_not_a_data_path() -> None:
    graph = _graph()
    assert all(p.target != CLUSTER for p in agent_identity_reach_paths(graph, _outgoing(graph)))


def test_fan_out_per_identity_is_capped_after_filtering_to_data() -> None:
    graph = _graph()
    # Non-data targets sort first and must not crowd out the data the identity reaches.
    for i in range(MAX_TARGETS_PER_IDENTITY + 15):
        graph.add_node(_node(f"aaa:cluster:{i:03d}", E.CLUSTER))
        graph.add_edge(UnifiedEdge(source=ROLE, target=f"aaa:cluster:{i:03d}", relationship=R.CAN_ACCESS))
        graph.add_node(_node(f"aws:bucket:000000000000:extra-{i:03d}", E.DATA_STORE))
        graph.add_edge(UnifiedEdge(source=ROLE, target=f"aws:bucket:000000000000:extra-{i:03d}", relationship=R.CAN_ACCESS))
    paths = [p for p in agent_identity_reach_paths(graph, _outgoing(graph)) if p.hops[1] == ROLE]
    assert len(paths) == MAX_TARGETS_PER_IDENTITY
    assert all(graph.nodes[p.target].entity_type == E.DATA_STORE or p.target == SENSITIVE for p in paths)


def test_a_capped_identity_is_reported_limited_not_complete() -> None:
    graph = _graph()
    for i in range(MAX_TARGETS_PER_IDENTITY + 5):
        graph.add_node(_node(f"aws:bucket:000000000000:extra-{i:03d}", E.DATA_STORE))
        graph.add_edge(UnifiedEdge(source=ROLE, target=f"aws:bucket:000000000000:extra-{i:03d}", relationship=R.CAN_ACCESS))
    agent_identity_reach_paths(graph, _outgoing(graph))
    status = graph.analysis_status[ANALYZER]
    assert status.status.value == "limited"
    assert "target_cap_reached" in status.reason_codes
    assert status.observed["identities_over_target_cap"] == 1


def test_an_uncapped_walk_stays_complete() -> None:
    graph = _graph()
    agent_identity_reach_paths(graph, _outgoing(graph))
    status = graph.analysis_status[ANALYZER]
    assert status.status.value == "complete"
    assert status.reason_codes == ()
    assert status.observed["identities_over_target_cap"] == 0


def test_agent_reach_paths_are_deterministic_across_edge_order() -> None:
    def run(seed: int) -> list[tuple[tuple[str, ...], tuple[str, ...], float]]:
        return [(tuple(p.hops), tuple(p.edges), p.composite_risk) for p in _derived_attack_paths(_graph(edge_order_seed=seed))]

    baseline = run(0)
    assert baseline
    assert all(run(seed) == baseline for seed in (1, 2, 3))


def test_parallel_edges_between_the_same_hops_serve_one_path_with_both_receipts() -> None:
    first = AttackPath(source="a", target="b", hops=["a", "b"], edges=["exposed_to"], composite_risk=70.0)
    second = AttackPath(source="a", target="b", hops=["a", "b"], edges=["stores"], composite_risk=60.0)
    other = AttackPath(source="a", target="c", hops=["a", "c"], edges=["stores"], composite_risk=65.0)
    served = rank_unique_paths([second, other, first])
    assert [p.hops for p in served] == [["a", "b"], ["a", "c"]]
    assert served[0].edges == ["exposed_to"]
    assert served[0].analysis["alternate_chain_relationships"] == [["stores"]]


def test_parallel_edges_in_a_graph_collapse_with_both_relationships_as_hop_evidence() -> None:
    graph = UnifiedGraph(scan_id="s", tenant_id="tenant-a")
    graph.add_node(_node("cloud:pii-bucket", E.CLOUD_RESOURCE, internet_exposed=True))
    graph.add_node(_node("data_store:cloud:pii-bucket", E.DATA_STORE, data_sensitivity="pii"))
    # Toxic-combination derivation follows the first stored link (stores); data exposure follows exposed_to.
    for rel in (R.STORES, R.EXPOSED_TO):
        graph.add_edge(UnifiedEdge(source="cloud:pii-bucket", target="data_store:cloud:pii-bucket", relationship=rel))
    served = [p for p in _derived_attack_paths(graph) if p.hops == ["cloud:pii-bucket", "data_store:cloud:pii-bucket"]]
    assert len(served) == 1
    receipt = served[0].hop_evidence[0]
    assert {receipt["relationship"], *receipt["parallel_relationships"]} == {"exposed_to", "stores"}


def test_parallel_relationships_survive_the_public_hop_receipt_contract() -> None:
    from agent_bom.graph.hop_evidence import exposure_hop_evidence

    path = AttackPath(source="a", target="b", hops=["a", "b"], edges=["exposed_to"])
    path.hop_evidence = [{"source_node_id": "a", "target_node_id": "b", "relationship": "exposed_to", "parallel_relationships": ["stores"]}]
    assert exposure_hop_evidence(path)[0]["parallel_relationships"] == ["stores"]
    path.hop_evidence = [{"source_node_id": "a", "target_node_id": "b", "relationship": "exposed_to"}]
    assert "parallel_relationships" not in exposure_hop_evidence(path)[0]
