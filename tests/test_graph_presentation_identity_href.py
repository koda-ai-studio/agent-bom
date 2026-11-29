"""The path card's identity action opens the recorded node in its snapshot, never an inventory name lookup."""

from __future__ import annotations

from agent_bom.api.graph_presentation import _next_actions_for_path
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType


def _graph(entry_type: EntityType) -> tuple[UnifiedGraph, AttackPath]:
    graph = UnifiedGraph(scan_id="snap-1", tenant_id="tenant-a")
    graph.add_node(UnifiedNode(id="agent:claims-triage-19", entity_type=entry_type, label="Claims Triage 19"))
    graph.add_node(UnifiedNode(id="role:batch", entity_type=EntityType.ROLE, label="batch"))
    graph.add_node(UnifiedNode(id="db:fills", entity_type=EntityType.DATA_STORE, label="fills"))
    graph.add_edge(UnifiedEdge(source="agent:claims-triage-19", target="role:batch", relationship=RelationshipType.ASSUMES))
    graph.add_edge(UnifiedEdge(source="role:batch", target="db:fills", relationship=RelationshipType.CAN_ACCESS))
    path = AttackPath(
        source="agent:claims-triage-19", target="db:fills", hops=["agent:claims-triage-19", "role:batch", "db:fills"], edges=[]
    )
    return graph, path


def test_identity_action_opens_the_recorded_node_in_its_snapshot() -> None:
    graph, path = _graph(EntityType.AGENT)
    action = next(item for item in _next_actions_for_path(graph, path, finding_ids=[]) if item["title"] == "Inspect exposed identity")
    assert action["href"] == "/security-graph?scan=snap-1&investigate=1&root=agent%3Aclaims-triage-19&lens=lineage"
    assert "/agents?name=" not in action["href"]


def test_a_service_account_is_not_sent_to_the_agent_inventory() -> None:
    graph, path = _graph(EntityType.SERVICE_ACCOUNT)
    action = next(item for item in _next_actions_for_path(graph, path, finding_ids=[]) if item["title"] == "Inspect exposed identity")
    assert action["href"].startswith("/security-graph?scan=snap-1&investigate=1&root=")
