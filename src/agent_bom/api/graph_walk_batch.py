"""Frontier edge reads for a breadth-first walk, a batch of queued nodes per query."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

# Queued nodes whose edges one query reads. Bounds the rows held at once and
# the parameters bound per statement; an early stop wastes at most one batch.
WALK_FRONTIER_BATCH = 256


class FrontierRowBatcher:
    """Each queued node's edge rows exactly as its own frontier query would return them.

    ``fetch(frontier)`` returns the edges touching any node of ``frontier`` once
    each, in rowid order. A node's rows are the subset touching it, kept in
    that order, which is what a single-node frontier query returns. Rows for
    the next batch of queued nodes are read together, and only when the walk
    first needs one of them.
    """

    def __init__(self, fetch: Callable[[set[str]], Sequence[Any]], *, batch: int = WALK_FRONTIER_BATCH) -> None:
        self._fetch = fetch
        self._batch = batch
        self._rows: dict[str, list[Any]] = {}

    def rows_for(self, queue: Sequence[tuple[str, int]], index: int) -> list[Any]:
        node_id = queue[index][0]
        if node_id not in self._rows:
            frontier = {queued for queued, _depth in queue[index : index + self._batch]}
            grouped: dict[str, list[Any]] = {queued: [] for queued in frontier}
            for row in self._fetch(frontier):
                source, target = row["source_id"], row["target_id"]
                if source in grouped:
                    grouped[source].append(row)
                if target != source and target in grouped:
                    grouped[target].append(row)
            self._rows = grouped
        return self._rows[node_id]


def walk_step(row: Any, node_id: str, direction: str) -> list[str]:
    """Neighbours of ``node_id`` across one stored edge row, as ``UnifiedEdge`` traversal defines them."""
    source, target = row["source_id"], row["target_id"]
    both_ways = row["direction"] == "bidirectional"
    found: list[str] = []
    if direction in {"forward", "both"}:
        if source == node_id:
            found.append(target)
        elif both_ways and target == node_id:
            found.append(source)
    if direction in {"reverse", "both"}:
        if target == node_id:
            found.append(source)
        elif both_ways and source == node_id:
            found.append(target)
    return found


__all__ = ["WALK_FRONTIER_BATCH", "FrontierRowBatcher", "walk_step"]
