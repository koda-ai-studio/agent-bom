"""KEV slice of the attack-path queue, with the semantics MCP ``exposure_paths kev`` uses.

The slice is the paths, among the first ``SEARCH_PATH_CAP`` ranked queue paths
matching the other filters, whose finding hops are (or are not)
known-exploited, paged. When that read is cut short by the cap the ranking is
reported incomplete, so the total is a lower bound rather than a confident count.

A snapshot whose path index stores the KEV facet answers the slice with
indexed reads (``snapshot_kev_page``). Otherwise, or when the tenant has a
suppression (its open/suppressed count needs every matching path), the whole
ranked queue is read and each path's hop nodes judged, as before.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from agent_bom.api.routes.graph_routes import _runtime
from agent_bom.api.scan_finding_read import suppressed_finding_ids
from agent_bom.graph.attack_path_queue import AttackPathFilters, RankedPathPage, _ranking_meta
from agent_bom.graph.attack_path_queue_rank import path_is_kev
from agent_bom.mcp_tools.exposure_queue import SEARCH_PATH_CAP, whole_queue


async def _stored_kev_page(
    graph_store: Any, tenant: str, scan_id: str, *, kev: bool, offset: int, limit: int, filters: AttackPathFilters
) -> tuple[Any, int, int, str, list[Any]] | None:
    reader = getattr(graph_store, "snapshot_kev_page", None)
    if not callable(reader):
        return None
    suppressed: frozenset[str] = await _runtime._graph_store_call(suppressed_finding_ids, tenant)
    if suppressed:
        return None
    found = await _runtime._graph_store_call(
        reader, tenant_id=tenant, scan_id=scan_id, kev=kev, cap=SEARCH_PATH_CAP, offset=offset, limit=limit, **filters.active()
    )
    if found is None:
        return None
    ranking = _ranking_meta(snapshot_total=found.snapshot_total, window=found.snapshot_total or 1)
    # As the whole-queue read: complete only when the cap held every filtered path.
    ranking["complete"] = bool(ranking.get("complete", True)) and found.filtered_total <= SEARCH_PATH_CAP
    ranked = RankedPathPage(found.scan_id, found.created_at, found.paths, found.total, found.snapshot_total, ranking)
    return ranked, 0, found.snapshot_total, "derived_graph_paths", []


async def kev_queue_page(
    graph_store: Any, tenant: str, scan_id: str, *, kev: bool, offset: int, limit: int, filters: AttackPathFilters
) -> tuple[Any, int, int, str, list[Any]]:
    """``(ranked page, materialized, derived, source, every matching path)``; the stored slice returns no matching list,
    which only a tenant with suppressions reads."""
    stored = await _stored_kev_page(graph_store, tenant, scan_id, kev=kev, offset=offset, limit=limit, filters=filters)
    if stored is not None:
        return stored
    whole = await whole_queue(graph_store, tenant, scan_id, filters)
    candidates = whole.ranked.paths
    hop_ids = {hop for path in candidates for hop in path.hops}
    nodes = await _runtime._graph_store_call(graph_store.nodes_by_ids, scan_id=whole.ranked.scan_id, tenant_id=tenant, node_ids=hop_ids)
    by_id = {node.id: node for node in nodes}
    matched = [path for path in candidates if path_is_kev(path, by_id) == kev]
    ranking = {**(whole.ranked.ranking or {})}
    ranking["complete"] = bool(ranking.get("complete", True)) and whole.covers_all_matches
    ranked = replace(whole.ranked, paths=matched[offset : offset + limit], total=len(matched), ranking=ranking)
    return ranked, whole.materialized_paths, whole.derived_paths, whole.source, matched
