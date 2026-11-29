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


class CappedFrontierRows:
    """Per-node edge rows for a walk whose single-node query is ordered and ``LIMIT``-ed.

    ``fetch(frontier, limit)`` returns ``(rows, hit)`` like the Postgres frontier
    query: rows touching any node of ``frontier`` in its order, at most
    ``limit`` of them, and whether more existed. A batch read capped at
    ``cap`` rows that does not hit the cap holds every row of every node in it.
    A batch that hits the cap is read again one node at a time, capped the same
    way. Each node therefore gets at least its first ``cap`` rows in query
    order, enough to reproduce any single-node read with ``limit < cap`` and
    whether it was cut short.
    """

    def __init__(
        self,
        fetch: Callable[[set[str], int], tuple[Sequence[Any], bool]],
        *,
        cap: int,
        endpoints: Callable[[Any], tuple[str, str]],
        batch: int = WALK_FRONTIER_BATCH,
    ) -> None:
        self._fetch = fetch
        self._cap = cap
        self._endpoints = endpoints
        self._batch = batch
        self._rows: dict[str, list[Any]] = {}

    def rows_for(self, queue: Sequence[tuple[str, int]], index: int) -> list[Any]:
        node_id = queue[index][0]
        if node_id not in self._rows:
            frontier = {queued for queued, _depth in queue[index : index + self._batch]}
            rows, hit = self._fetch(frontier, self._cap)
            if hit:
                self._rows = {node: list(self._fetch({node}, self._cap)[0]) for node in sorted(frontier)}
            else:
                grouped: dict[str, list[Any]] = {queued: [] for queued in frontier}
                for row in rows:
                    source, target = self._endpoints(row)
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


__all__ = ["WALK_FRONTIER_BATCH", "CappedFrontierRows", "FrontierRowBatcher", "walk_step"]
