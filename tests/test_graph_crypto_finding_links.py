"""Crypto findings attach to the MCP server the scan linked them to, and only when that link is exact.

A crypto finding names its servers and agents by display name (the file sat in
that server's working directory). The graph binds the finding to a server node
only when the agent name resolves to exactly one agent and that agent uses
exactly one server of that name; anything ambiguous or unknown stays unlinked.
"""

from __future__ import annotations

from agent_bom.cbom.findings import crypto_findings
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.finding_row_projection import finding_row_node_id, project_finding_rows
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType
from tests.api.test_findings_crypto_filters_api import crypto_block


def _estate() -> UnifiedGraph:
    graph = UnifiedGraph()
    for agent, server in (("desk", "keysvc"), ("laptop", "keysvc"), ("laptop", "signer"), ("twin", "x"), ("twin", "y")):
        agent_id, server_id = f"agent:{agent}", f"server:{agent}:{server}"
        if agent_id not in graph.nodes:
            graph.add_node(UnifiedNode(id=agent_id, entity_type=EntityType.AGENT, label=agent if agent != "twin" else "dup"))
        graph.add_node(UnifiedNode(id=server_id, entity_type=EntityType.SERVER, label=server))
        graph.add_edge(UnifiedEdge(source=agent_id, target=server_id, relationship=RelationshipType.USES))
    graph.add_node(UnifiedNode(id="agent:twin2", entity_type=EntityType.AGENT, label="dup"))
    return graph


def _rows(servers: list[str], agents: list[str]) -> list[dict]:
    finding = crypto_findings({"crypto_bom": crypto_block()})[0]
    finding.affected_servers, finding.affected_agents = servers, agents
    return [finding.to_dict()]


def _server_targets(graph: UnifiedGraph, rows: list[dict]) -> set[str]:
    node_id = finding_row_node_id(rows[0])
    assert node_id is not None
    return {
        edge.target
        for edge in graph.edges_from(node_id)
        if edge.relationship == RelationshipType.AFFECTS and graph.nodes[edge.target].entity_type == EntityType.SERVER
    }


def test_finding_binds_to_the_one_server_its_agent_uses() -> None:
    graph, rows = _estate(), _rows(["keysvc"], ["desk"])
    project_finding_rows(graph, rows)
    assert _server_targets(graph, rows) == {"server:desk:keysvc"}
    edge = next(edge for edge in graph.edges_from(finding_row_node_id(rows[0]) or "") if edge.target == "server:desk:keysvc")
    assert edge.evidence["source"] == "crypto-scan" and edge.evidence["tier"] == "static_scan"


def test_each_agent_server_pair_binds_separately() -> None:
    graph, rows = _estate(), _rows(["keysvc", "signer"], ["desk", "laptop"])
    project_finding_rows(graph, rows)
    assert _server_targets(graph, rows) == {"server:desk:keysvc", "server:laptop:keysvc", "server:laptop:signer"}


def test_ambiguous_or_unknown_names_never_bind() -> None:
    for servers, agents in ((["x"], ["dup"]), (["keysvc"], []), (["ghost"], ["desk"]), (["keysvc"], ["nobody"])):
        graph, rows = _estate(), _rows(servers, agents)
        project_finding_rows(graph, rows)
        assert _server_targets(graph, rows) == set(), (servers, agents)


def test_projection_is_idempotent() -> None:
    graph, rows = _estate(), _rows(["keysvc"], ["desk"])
    project_finding_rows(graph, rows)
    project_finding_rows(graph, rows)
    node_id = finding_row_node_id(rows[0]) or ""
    assert sum(1 for edge in graph.edges_from(node_id) if edge.target == "server:desk:keysvc") == 1
