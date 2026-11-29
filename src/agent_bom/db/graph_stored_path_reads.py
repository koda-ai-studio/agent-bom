"""Reads of a snapshot's stored attack-path index, shared by the SQLite and Postgres stores.

Scan snapshots keep their paths only in ``graph_attack_paths``, the ranked index
``GET /v1/graph/attack-paths`` serves; the legacy ``attack_paths`` table is
filled only by graphs saved with in-memory paths. Every per-snapshot path read
answers from the index when it matches this runtime's derivation, so paging,
per-source reads, impact depth and the delta digest count the same paths as the
queue. Each function returns ``None`` when the caller should keep reading the
legacy table. Every statement filters on ``(tenant_id, scan_id)``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from agent_bom.graph.fix_first_index import (
    CROWN_JEWEL_NODES_KEY,
    CROWN_JEWEL_PATHS_KEY,
    EXPOSURE_PATHS_KEY,
    PRESENTATION_GROUPS_KEY,
    StoredFixFirstIndex,
    fix_first_index_facts,
)
from agent_bom.graph.path_records import AttackPath
from agent_bom.graph.snapshot_paths import path_from_json, stored_paths_current


def _status(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def stored_index_current(conn: Any, *, tenant_id: str, scan_id: str, ph: str) -> bool:
    """Whether the snapshot's stored paths are complete for this runtime's derivation."""
    row = conn.execute(
        f"SELECT analysis_status FROM graph_snapshots WHERE tenant_id = {ph} AND scan_id = {ph}",  # nosec B608 - placeholder only
        (tenant_id, scan_id),
    ).fetchone()
    return row is not None and stored_paths_current(_status(row[0]))


def stored_paths_page(conn: Any, *, tenant_id: str, scan_id: str, offset: int, limit: int, ph: str) -> tuple[list[AttackPath], int] | None:
    """One page of stored paths in rank order with the snapshot total; ``None`` without a current index."""
    if not stored_index_current(conn, tenant_id=tenant_id, scan_id=scan_id, ph=ph):
        return None
    scope = f"FROM graph_attack_paths WHERE tenant_id = {ph} AND scan_id = {ph}"
    total = conn.execute(f"SELECT COUNT(*) {scope}", (tenant_id, scan_id)).fetchone()[0]  # nosec B608 - static scope
    rows = conn.execute(
        f"SELECT path_json {scope} ORDER BY rank_index LIMIT {ph} OFFSET {ph}",  # nosec B608 - static scope
        (tenant_id, scan_id, limit, offset),
    ).fetchall()
    return [path_from_json(row[0]) for row in rows], int(total or 0)


def stored_paths_for_sources(conn: Any, *, tenant_id: str, scan_id: str, source_ids: Iterable[str], ph: str) -> list[AttackPath] | None:
    """Stored paths starting at ``source_ids``, in rank order; ``None`` without a current index."""
    if not stored_index_current(conn, tenant_id=tenant_id, scan_id=scan_id, ph=ph):
        return None
    sources = sorted(source_ids)
    if not sources:
        return []
    rows = conn.execute(
        f"SELECT path_json FROM graph_attack_paths WHERE tenant_id = {ph} AND scan_id = {ph} "  # nosec B608 - placeholders only
        f"AND source_node IN ({','.join(ph for _ in sources)}) ORDER BY rank_index",
        (tenant_id, scan_id, *sources),
    ).fetchall()
    return [path_from_json(row[0]) for row in rows]


def stored_longest_path_to(conn: Any, *, tenant_id: str, scan_id: str, node_id: str, ph: str) -> int | None:
    """Edges on the longest stored path ending at ``node_id``; ``None`` without a current index."""
    if not stored_index_current(conn, tenant_id=tenant_id, scan_id=scan_id, ph=ph):
        return None
    row = conn.execute(
        f"SELECT MAX(hop_count) FROM graph_attack_paths WHERE tenant_id = {ph} AND scan_id = {ph} AND target_node = {ph}",  # nosec B608
        (tenant_id, scan_id, node_id),
    ).fetchone()
    return int(row[0] or 0) if row else 0


def stored_path_endpoints(conn: Any, *, tenant_id: str, scan_id: str, ph: str) -> list[tuple[str, str]] | None:
    """``(source, target)`` of every stored path, for the prior-snapshot delta digest; ``None`` when none are stored.

    Not gated on the derivation version: an endpoint pair is stable across
    derivation changes, and a stale index still says which routes existed.
    """
    rows = conn.execute(
        f"SELECT source_node, target_node FROM graph_attack_paths WHERE tenant_id = {ph} AND scan_id = {ph}",  # nosec B608
        (tenant_id, scan_id),
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows] if rows else None


def stored_fix_first_index(
    conn: Any, *, tenant_id: str, scan_id: str, groups: int, head: int, jewel_limit: int, ph: str
) -> StoredFixFirstIndex | None:
    """The snapshot's fix-first index reads; ``None`` when the snapshot cannot answer from its index.

    That is a snapshot without current stored paths or without the recorded
    fix-first order, and one holding crown jewels that no stored path ends
    at, whose campaigns come from the whole-graph engine.
    """
    row = conn.execute(
        f"SELECT created_at, analysis_status, node_count, edge_count FROM graph_snapshots "  # nosec B608 - placeholders only
        f"WHERE tenant_id = {ph} AND scan_id = {ph}",
        (tenant_id, scan_id),
    ).fetchone()
    status = _status(row[1]) if row is not None else {}
    raw_paths = status.get("paths")
    paths_status: dict[str, Any] = raw_paths if isinstance(raw_paths, dict) else {}
    facts = fix_first_index_facts(paths_status.get("observed")) if stored_paths_current(status) else None
    if row is None or facts is None:
        return None
    scope = f"FROM graph_attack_paths WHERE tenant_id = {ph} AND scan_id = {ph}"
    key = (tenant_id, scan_id)
    jewel_paths: list[AttackPath] = []
    if facts[CROWN_JEWEL_NODES_KEY]:
        if not facts[CROWN_JEWEL_PATHS_KEY]:
            return None
        jewel_rows = conn.execute(
            f"SELECT path_json {scope} AND target_crown_jewel = 1 ORDER BY rank_index LIMIT {ph}",  # nosec B608 - placeholders only
            (*key, jewel_limit),
        ).fetchall()
        jewel_paths = [path_from_json(item[0]) for item in jewel_rows]
    # Ordered as the presentation index stores them, so the read is that index's range; ordered by rank alone,
    # SQLite walks the rank index over every stored path and probes each row (seconds cold at 10^6 nodes).
    group_rows = sorted(
        conn.execute(
            f"SELECT fix_first_rank, presentation_index, path_json {scope} AND presentation_index < {ph} "  # nosec B608
            "ORDER BY presentation_index, fix_first_rank",
            (*key, groups),
        ).fetchall(),
        key=lambda item: int(item[0]),
    )
    binding_rows = conn.execute(
        f"SELECT remediation_binding {scope} AND fix_first_rank < {ph} ORDER BY fix_first_rank",  # nosec B608 - placeholders only
        (*key, head),
    ).fetchall()
    observed = paths_status.get("observed") or {}
    return StoredFixFirstIndex(
        scan_id=scan_id,
        created_at=str(row[0] or ""),
        analysis_status=status,
        node_count=int(row[2] or 0),
        edge_count=int(row[3] or 0),
        total_paths=int(observed.get("count") or 0),
        presentation_groups=facts[PRESENTATION_GROUPS_KEY],
        exposure_paths=facts[EXPOSURE_PATHS_KEY],
        crown_jewel_paths=facts[CROWN_JEWEL_PATHS_KEY],
        group_paths=[(int(item[1]), path_from_json(item[2])) for item in group_rows],
        remediation_bindings=[str(item[0]) for item in binding_rows],
        jewel_paths=jewel_paths,
    )


__all__ = [
    "stored_fix_first_index",
    "stored_index_current",
    "stored_longest_path_to",
    "stored_path_endpoints",
    "stored_paths_for_sources",
    "stored_paths_page",
]
