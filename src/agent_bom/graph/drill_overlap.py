"""Page-dependent drill-down parts for stored scopes whose children overlap.

Each child's own roll-up does not depend on its siblings, but two parts of a
``drill_down`` page do when children share descendants (a package two
workloads ship): the reconciliation metadata counts the page's distinct
descendants and occurrences, and the relationship rows assign a shared node to
the first page entry, in rank order, that contains it. For those scopes the
snapshot stores each child's descendant and occurrence sets and the scope's
non-containment edges as packed integers. This module recomputes both parts
for one page exactly as ``drill_down`` does, reading only the page's children.

Integers are positions in the snapshot's node order and in a per-snapshot
occurrence-key table; only identity matters, so neither table is stored.
"""

from __future__ import annotations

import sys
import zlib
from array import array
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Any

from agent_bom.graph.rollup_edges import MAX_CROSS_CONTAINER_EDGES, _connections, _entry_connections


def pack(values: Iterable[int]) -> bytes:
    """Unsigned 32-bit integers, little-endian, deflated."""
    packed = array("I", values)
    if sys.byteorder == "big":
        packed.byteswap()
    return zlib.compress(packed.tobytes(), 1)


def unpack(blob: bytes | memoryview | None) -> array:
    values = array("I")
    if blob:
        values.frombytes(zlib.decompress(bytes(blob)))
        if sys.byteorder == "big":
            values.byteswap()
    return values


def reconciliation_counts(members: Sequence[bytes], occurrences: Sequence[bytes]) -> dict[str, int]:
    """``aggregate_count_metadata`` totals over the page entries' stored sets."""
    seen: Counter[int] = Counter()
    for blob in members:
        seen.update(unpack(blob))
    occurred: Counter[int] = Counter()
    for blob in occurrences:
        occurred.update(unpack(blob))
    return {
        "distinct": len(seen),
        "memberships": sum(seen.values()),
        "shared": sum(count > 1 for count in seen.values()),
        "distinct_occurrences": len(occurred),
        "occurrence_memberships": sum(occurred.values()),
    }


def edge_rows(
    page: Sequence[tuple[str, int, bytes]], edge_blob: bytes, vocabulary: dict[str, list[str]]
) -> tuple[list[dict[str, Any]], int, dict[str, dict[str, Any]]]:
    """``cross_container_edge_rows`` for a page of ``(child_id, node_index, descendants)`` in rank order."""
    owner: dict[int, str] = {}
    for child_id, node_index, members in page:
        owner[node_index] = child_id
        for member in unpack(members):
            owner.setdefault(member, child_id)
    relationships, directions = vocabulary["relationships"], vocabulary["directions"]
    quads = unpack(edge_blob)
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}
    for offset in range(0, len(quads), 4):
        source = owner.get(quads[offset])
        target = owner.get(quads[offset + 1])
        if not source or not target or source == target:
            continue
        relationship, direction = relationships[quads[offset + 2]], directions[quads[offset + 3]]
        entry = aggregated.setdefault(
            (source, target), {"source": source, "target": target, "count": 0, "relationships": set(), "directions": set(), "rc": Counter()}
        )
        entry["count"] += 1
        entry["relationships"].add(relationship)
        entry["directions"].add(direction)
        entry["rc"][relationship] += 1
    rows = [
        {
            "source": entry["source"],
            "target": entry["target"],
            "count": entry["count"],
            "relationships": sorted(entry["relationships"]),
            "directions": sorted(entry["directions"]),
            "relationship_counts": dict(sorted(entry["rc"].items())),
        }
        for entry in aggregated.values()
    ]
    rows.sort(key=lambda row: (-int(row["count"]), str(row["source"]), str(row["target"])))
    return rows[:MAX_CROSS_CONTAINER_EDGES], len(rows), _entry_connections(rows)


__all__ = ["_connections", "edge_rows", "pack", "reconciliation_counts", "unpack"]
