"""Attach crypto findings to the MCP servers the scan linked them to, only where the link is exact.

A crypto finding names the servers and agents whose working directory holds
the file. Those are display names, so the projection binds a finding to a
server node only when the agent name resolves to exactly one agent node and
that agent uses exactly one server of that name. Ambiguous or unknown names
stay unlinked rather than guessed; source files carry no package ownership, so
no package edge is drawn.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.edge_evidence import SOURCE_TIERS, edge_evidence
from agent_bom.graph.types import EntityType, RelationshipType

CRYPTO_SOURCE = "CRYPTO_SCAN"
CRYPTO_COLLECTOR = "crypto-scan"


def _names(value: Any) -> list[str]:
    return sorted({str(item).strip() for item in value if str(item).strip()}) if isinstance(value, list) else []


def _agents_by_label(graph: UnifiedGraph) -> dict[str, list[str]]:
    agents: dict[str, list[str]] = defaultdict(list)
    for node in graph.nodes.values():
        if node.entity_type == EntityType.AGENT:
            agents[node.label].append(node.id)
    return agents


def _servers_used(graph: UnifiedGraph, agent_id: str, name: str) -> list[str]:
    return [
        edge.target
        for edge in graph.edges_from(agent_id)
        if edge.relationship == RelationshipType.USES
        and (server := graph.nodes.get(edge.target)) is not None
        and server.entity_type == EntityType.SERVER
        and server.label == name
    ]


def _linked(graph: UnifiedGraph, finding_id: str, server_id: str) -> bool:
    return any(edge.target == server_id and edge.relationship == RelationshipType.AFFECTS for edge in graph.edges_from(finding_id))


def _exact_servers(graph: UnifiedGraph, agents_by_label: dict[str, list[str]], agents: list[str], servers: list[str]) -> list[str]:
    exact: list[str] = []
    for agent in agents:
        candidates = agents_by_label.get(agent, [])
        if len(candidates) != 1:
            continue
        for server in servers:
            used = _servers_used(graph, candidates[0], server)
            if len(used) == 1:
                exact.append(used[0])
    return exact


def link_crypto_findings(graph: UnifiedGraph, rows: list[dict[str, Any]], node_id_for: Callable[[dict[str, Any]], str | None]) -> int:
    """Add an AFFECTS edge from each crypto finding node to every exactly-resolved server; return the count."""
    agents_by_label: dict[str, list[str]] | None = None
    added = 0
    for row in rows:
        servers, agents = _names(row.get("affected_servers")), _names(row.get("affected_agents"))
        finding_id = node_id_for(row) if row.get("source") == CRYPTO_SOURCE and servers and agents else None
        if finding_id is None or finding_id not in graph.nodes:
            continue
        agents_by_label = agents_by_label if agents_by_label is not None else _agents_by_label(graph)
        evidence = edge_evidence(CRYPTO_COLLECTOR, SOURCE_TIERS[CRYPTO_COLLECTOR], "finding_row", finding_id=row.get("id"))
        for server_id in _exact_servers(graph, agents_by_label, agents, servers):
            if not _linked(graph, finding_id, server_id):
                graph.add_edge(
                    UnifiedEdge(source=finding_id, target=server_id, relationship=RelationshipType.AFFECTS, evidence=dict(evidence))
                )
                added += 1
    return added
