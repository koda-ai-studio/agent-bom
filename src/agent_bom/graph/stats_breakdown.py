"""Per-entity-type node, finding-severity and edge counts, stored with a snapshot for type-filtered stats.

``snapshot_stats`` with an ``entity_types`` filter (the graph page's canvas
read) grouped the filtered nodes twice and counted every edge of the snapshot
with two membership lookups each. The breakdown records, per entity type, the
node count and the rated findings by severity, and the edges per
``(relationship, source type, target type)`` whose endpoints are both
snapshot nodes; any type filter is then a sum over it. Counting rules are the
live queries': a severity counts when :func:`counts_as_finding` holds (the rule
the unfiltered ``risk_summary`` already stores), and an edge with a missing
endpoint never counts. A severity floor still reads live.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from typing import Any

from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.severity_floor import counts_as_finding
from agent_bom.graph.types import EntityType, RelationshipType

BREAKDOWN_VERSION = 1
STATS_BREAKDOWN_SQL = "UPDATE graph_snapshots SET stats_breakdown = ? WHERE tenant_id = ? AND scan_id = ?"
_READ = {
    "?": "SELECT stats_breakdown FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
    "%s": "SELECT stats_breakdown FROM graph_snapshots WHERE tenant_id = %s AND scan_id = %s",
}


def _value(member: Any) -> str:
    return member.value if isinstance(member, (EntityType, RelationshipType)) else str(member)


def stats_breakdown(graph: UnifiedGraph) -> str:
    """The snapshot's breakdown as stored JSON."""
    nodes = graph.nodes
    node_counts: Counter[str] = Counter()
    severities: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for node in nodes.values():
        entity_type = _value(node.entity_type)
        node_counts[entity_type] += 1
        if node.severity and counts_as_finding(entity_type=entity_type, node_id=node.id, attributes=node.attributes):
            severities[entity_type][node.severity] += 1
    edges: Counter[tuple[str, str, str]] = Counter()
    for edge in graph.edges:
        source, target = nodes.get(edge.source), nodes.get(edge.target)
        if source is not None and target is not None:
            edges[(_value(edge.relationship), _value(source.entity_type), _value(target.entity_type))] += 1
    return json.dumps(
        {
            "v": BREAKDOWN_VERSION,
            "nodes": dict(sorted(node_counts.items())),
            "severities": {entity_type: dict(sorted(counts.items())) for entity_type, counts in sorted(severities.items())},
            "edges": [[*key, count] for key, count in sorted(edges.items())],
        },
        separators=(",", ":"),
    )


def stored_breakdown(conn: Any, tenant_id: str, scan_id: str, *, marker: str = "?") -> dict[str, Any] | None:
    """The snapshot's stored breakdown, or None when it must be computed live (older snapshot or store)."""
    try:
        row = conn.execute(_READ[marker], (tenant_id, scan_id)).fetchone()
    except sqlite3.OperationalError:  # a SQLite store not yet migrated computes live
        return None
    raw = row[0] if row else None
    if not raw:
        return None
    decoded = json.loads(raw)
    return decoded if isinstance(decoded, dict) and decoded.get("v") == BREAKDOWN_VERSION else None


def filtered_counts(
    breakdown: dict[str, Any], entity_types: set[str]
) -> tuple[int, dict[str, int], dict[str, int], int, list[tuple[str, int]]]:
    """``(total nodes, node types, severity counts, total edges, relationship rows)`` for a type filter."""
    node_types = {entity_type: int(count) for entity_type, count in breakdown["nodes"].items() if entity_type in entity_types and count}
    severity: Counter[str] = Counter()
    for entity_type, counts in breakdown["severities"].items():
        if entity_type in entity_types:
            severity.update({str(key): int(value) for key, value in counts.items()})
    relationships: Counter[str] = Counter()
    for relationship, source_type, target_type, count in breakdown["edges"]:
        if source_type in entity_types and target_type in entity_types:
            relationships[str(relationship)] += int(count)
    return (
        sum(node_types.values()),
        node_types,
        dict(sorted(severity.items())),
        sum(relationships.values()),
        sorted(relationships.items()),
    )


__all__ = ["BREAKDOWN_VERSION", "STATS_BREAKDOWN_SQL", "filtered_counts", "stats_breakdown", "stored_breakdown"]
