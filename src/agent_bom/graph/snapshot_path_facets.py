"""Filtered attack-path queue reads from per-path facets fixed when the path index is written.

The stored queue already records each path's worst on-path severity rank,
whether it exposes a credential and its entrypoint type. It now also records
whether a finding hop is known-exploited (``is_kev``, the
:func:`~agent_bom.graph.attack_path_queue_rank.path_is_kev` verdict over the
snapshot's own nodes), and the snapshot row carries the path count per facet
combination (``graph_snapshots.path_facet_counts``), written in the same
transaction as the rows.

So a filtered queue total is a sum over those counts instead of a scan of
every stored path, and the KEV slice is an indexed read instead of loading up
to ``SEARCH_PATH_CAP`` paths and their hop nodes. A snapshot written without
the counts (``NULL``) keeps the live reads, and its ``is_kev`` is never trusted.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from agent_bom.core.severity import severity_rank
from agent_bom.graph.snapshot_paths import queue_filter_sql

#: ``(severity_rank, has_credential, is_kev, source_type)`` -> paths.
FacetCounts = dict[tuple[int, bool, bool, str], int]

PATH_FACETS_UPDATE = "UPDATE graph_snapshots SET path_facet_counts = ? WHERE tenant_id = ? AND scan_id = ?"
PATH_FACETS_UPDATE_PG = "UPDATE graph_snapshots SET path_facet_counts = %s WHERE tenant_id = %s AND scan_id = %s"


def path_facet_counts(rows: Iterable[Any]) -> FacetCounts:
    """Stored paths per facet combination, from the rows written with the index."""
    counts = Counter((int(row.severity_rank), bool(row.has_credential), bool(row.is_kev), str(row.source_type)) for row in rows)
    return dict(counts)


def encode_facet_counts(counts: FacetCounts) -> str:
    return json.dumps(sorted([rank, int(cred), int(kev), source, count] for (rank, cred, kev, source), count in counts.items()))


def decode_facet_counts(raw: Any) -> FacetCounts | None:
    if not raw:
        return None
    return {(int(rank), bool(cred), bool(kev), str(source)): int(count) for rank, cred, kev, source, count in json.loads(raw)}


def facet_total(
    counts: Mapping[tuple[int, bool, bool, str], int],
    *,
    min_severity: str | None = None,
    has_credential: bool | None = None,
    source_type: str | None = None,
    kev: bool | None = None,
) -> int:
    """Paths matching ``queue_filter_sql`` (and the KEV verdict), counted from the stored facets."""
    floor = severity_rank(min_severity) if min_severity else None
    return sum(
        count
        for (rank, cred, is_kev, source), count in counts.items()
        if (floor is None or rank >= floor)
        and (has_credential is None or cred == has_credential)
        and (not source_type or source == source_type)
        and (kev is None or is_kev == kev)
    )


@dataclass(frozen=True, slots=True)
class StoredKevSlice:
    """The KEV slice of the first ``cap`` filtered queue paths, read from the stored facets."""

    scan_id: str
    created_at: str
    paths: list[Any]
    total: int
    filtered_total: int
    snapshot_total: int


def kev_slice(
    rows: Callable[[str, Sequence[Any]], list[Any]],
    *,
    marker: str,
    where: str,
    params: Sequence[Any],
    counts: FacetCounts,
    filters: Mapping[str, Any],
    kev: bool,
    cap: int,
    offset: int,
    limit: int,
) -> tuple[list[str], int, int]:
    """``(path_json page, kev total, filtered total)`` over the first ``cap`` paths matching ``where`` in queue order.

    The whole-queue read this replaces stops at ``cap`` filtered paths; past it the
    slice is bounded by the queue rank of the ``cap``-th filtered path (an index-only seek).
    """
    filtered_total = facet_total(counts, **filters)
    scope = f"FROM graph_attack_paths WHERE tenant_id = {marker} AND scan_id = {marker}"
    bound, bound_params = "", []
    if filtered_total > cap:
        last = rows(f"SELECT queue_rank {scope}{where} ORDER BY queue_rank LIMIT 1 OFFSET {marker}", (*params, cap - 1))  # nosec B608
        bound, bound_params = f" AND queue_rank <= {marker}", [int(last[0][0])]
        total = int(rows(f"SELECT COUNT(*) {scope}{where} AND is_kev = {marker}{bound}", (*params, int(kev), *bound_params))[0][0])  # nosec B608
    else:
        total = facet_total(counts, **filters, kev=kev)
    page = rows(
        f"SELECT path_json {scope}{where} AND is_kev = {marker}{bound} ORDER BY queue_rank LIMIT {marker} OFFSET {marker}",  # nosec B608
        (*params, int(kev), *bound_params, limit, offset),
    )
    return [item[0] for item in page], total, filtered_total


Rows = Callable[[str, Sequence[Any]], list[Any]]


def queue_page_rows(
    rows: Rows,
    *,
    marker: str,
    snapshot_total: int | None,
    facets: FacetCounts | None,
    filters: Mapping[str, Any],
    offset: int,
    limit: int,
) -> tuple[list[Any], int, int]:
    """``(path_json page, total, snapshot total)``; *rows* binds tenant and scan ahead of the given parameters.

    Totals come from the counts stamped with the index when it has them; a COUNT runs only for
    a snapshot written without them (``snapshot_total`` / ``facets`` of ``None``).
    """
    where, params = queue_filter_sql(placeholder=marker, **{"min_severity": None, "has_credential": None, "source_type": None, **filters})
    scope = f"FROM graph_attack_paths WHERE tenant_id = {marker} AND scan_id = {marker}"
    if snapshot_total is None:
        snapshot_total = int(rows(f"SELECT COUNT(*) {scope}", ())[0][0])  # nosec B608 - static scope
    if not where:
        total = snapshot_total
    elif facets is not None:
        total = facet_total(facets, **filters)
    else:
        total = int(rows(f"SELECT COUNT(*) {scope}{where}", params)[0][0])  # nosec B608 - static predicates
    page = rows(f"SELECT path_json {scope}{where} ORDER BY queue_rank LIMIT {marker} OFFSET {marker}", (*params, limit, offset))  # nosec B608
    return [item[0] for item in page], total, snapshot_total


def kev_page_rows(
    rows: Rows, *, marker: str, facets: FacetCounts, filters: Mapping[str, Any], kev: bool, cap: int, offset: int, limit: int
) -> tuple[list[Any], int, int]:
    """``(path_json page, kev total, filtered total)``: the KEV slice of the first ``cap`` filtered queue paths."""
    where, params = queue_filter_sql(placeholder=marker, **{"min_severity": None, "has_credential": None, "source_type": None, **filters})
    return kev_slice(
        rows, marker=marker, where=where, params=params, counts=facets, filters=filters, kev=kev, cap=cap, offset=offset, limit=limit
    )


__all__ = [
    "PATH_FACETS_UPDATE",
    "PATH_FACETS_UPDATE_PG",
    "FacetCounts",
    "StoredKevSlice",
    "decode_facet_counts",
    "encode_facet_counts",
    "facet_total",
    "kev_page_rows",
    "kev_slice",
    "queue_page_rows",
    "path_facet_counts",
]
