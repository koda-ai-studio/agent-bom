"""Fold SQLite rows into one private, ordered projection without decoding stable repeats."""

from __future__ import annotations

import json
import sqlite3
import sys
from typing import Any

from agent_bom.graph import EntityType, NodeDimensions, NodeStatus, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode


# A legacy row without either timestamp inherits the source snapshot clock.
# A direct fold would otherwise stamp the time of the combined graph.
def stored_node(row: sqlite3.Row, source_time: str) -> UnifiedNode:
    return UnifiedNode.from_stored(
        id=row["id"],
        entity_type=EntityType(row["entity_type"]),
        label=row["label"],
        category_uid=row["category_uid"],
        class_uid=row["class_uid"],
        type_uid=row["type_uid"],
        status=NodeStatus(row["status"]),
        risk_score=row["risk_score"],
        severity=row["severity"] or "",
        severity_id=row["severity_id"],
        first_seen=row["first_seen"] or row["last_seen"] or source_time,
        last_seen=row["last_seen"],
        attributes=json.loads(row["attributes"]),
        compliance_tags=json.loads(row["compliance_tags"]),
        data_sources=json.loads(row["data_sources"]),
        dimensions=NodeDimensions.from_dict(json.loads(row["dimensions"])),
    )


def stored_edge(row: sqlite3.Row, source_time: str) -> UnifiedEdge:
    return UnifiedEdge.from_stored(
        source=row["source_id"],
        target=row["target_id"],
        relationship=RelationshipType(row["relationship"]),
        direction=row["direction"],
        weight=row["weight"],
        traversable=bool(row["traversable"]),
        first_seen=row["first_seen"] or row["last_seen"] or source_time,
        last_seen=row["last_seen"],
        valid_from=row["valid_from"] or row["first_seen"],
        valid_to=row["valid_to"],
        confidence=row["confidence"],
        provenance=json.loads(row["provenance"] or "{}"),
        source_scan_id=row["source_scan_id"] or row["scan_id"],
        source_run_id=row["source_run_id"] or "",
        evidence=json.loads(row["evidence"]),
        activity_id=row["activity_id"],
    )


def _node_state(node: UnifiedNode) -> tuple[Any, ...]:
    # Copy the mutable lists before the merge. Attributes are replaced, not mutated.
    return (
        node.first_seen,
        node.last_seen,
        node.risk_score,
        node.severity,
        node.severity_id,
        node.dimensions,
        tuple(node.data_sources),
        tuple(node.compliance_tags),
    )


def _edge_state(entry: UnifiedEdge | tuple[UnifiedEdge, UnifiedEdge]) -> tuple[Any, ...]:
    # The reverse twin shares dictionaries. Its scalars follow the forward edge.
    edge = entry[0] if isinstance(entry, tuple) else entry
    return edge.first_seen, edge.last_seen, edge.confidence, json.dumps((edge.evidence, edge.provenance))


class SnapshotRows:
    """Restore one stored graph without re-applying the write contract."""

    def __init__(self, graph: UnifiedGraph) -> None:
        self.graph = graph

    def add_node(self, row: sqlite3.Row, source_time: str) -> None:
        self.graph.add_node(stored_node(row, source_time))

    def add_edge(self, row: sqlite3.Row, source_time: str) -> None:
        self.graph.add_stored_edge(stored_edge(row, source_time))


class ProjectionRows:
    """Fold in source order, remembering only inputs proven to leave the result unchanged.

    Per-key proofs expire on every change. A bounded cache may forget them at any time.
    No state survives the rebuild, and source membership and revisions remain mandatory.
    """

    _limit = 16384
    _bytes = 32 * 1024 * 1024

    def __init__(self, graph: UnifiedGraph):
        self.graph = graph
        self._stable: dict[Any, list[tuple[Any, ...]]] = {}
        self._remaining = self._bytes
        self.reader: sqlite3.Connection | None = None

    def _remember(self, key: Any, values: tuple[Any, ...]) -> None:
        # The byte budget counts even evicted entries until the next reset.
        cost = sum(sys.getsizeof(v) for v in values) + sys.getsizeof(key) + sys.getsizeof(values)
        if cost > self._remaining or len(self._stable) >= self._limit:
            self._stable.clear()
            self._remaining = self._bytes
        if cost <= self._remaining:
            entries = self._stable.setdefault(key, [])
            if len(entries) < 4:
                self._remaining -= cost
                entries.append(values)

    def add_node(self, row: sqlite3.Row, source_time: str) -> None:
        if row["tenant_id"] != self.graph.tenant_id:
            raise ValueError("Current estate source tenant mismatch")
        key = row["id"]
        existing = self.graph.nodes.get(key)
        if existing is None or not row["first_seen"]:
            self._stable.pop(key, None)
            self.graph.add_node(stored_node(row, source_time))
            return
        # The explicit projection SELECT puts id first and tenant last.
        # A sqlite3.Row name lookup scans every preceding column.
        values = row[1:-1]
        if values in self._stable.get(key, ()):
            return
        before = _node_state(existing)
        attributes = existing.attributes
        self.graph.add_node(stored_node(row, source_time))
        # Only serialize possible no-ops. JSON distinguishes nested true, 1
        # and 1.0, signed zero and key ordering even when dicts compare equal.
        if (
            before != _node_state(existing)
            or attributes != existing.attributes
            or json.dumps(attributes) != json.dumps(existing.attributes)
        ):
            self._stable.pop(key, None)
        else:
            self._remember(key, values)

    def add_edge(self, row: sqlite3.Row, source_time: str) -> None:
        if row["tenant_id"] != self.graph.tenant_id:
            raise ValueError("Current estate source tenant mismatch")
        key = row["source_id"], row["target_id"], row["relationship"]
        existing = self.graph._edge_keys.get(key)
        if existing is None:
            self.graph.add_edge(stored_edge(row, source_time))
            return
        # Duplicate edges union evidence and provenance and maximize confidence.
        # The first edge owns direction, validity and source_scan_id. Runtime
        # receipts carry their own timestamps in evidence.
        values = (*key, row["evidence"], row["provenance"], row["confidence"])
        if values in self._stable.get(key, ()):
            return
        before = _edge_state(existing)
        self.graph.add_edge(stored_edge(row, source_time))
        if before != _edge_state(existing):
            self._stable.pop(key, None)
        else:
            self._remember(key, values)
