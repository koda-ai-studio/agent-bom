"""SQLite storage for write-time drill-down scopes (see :mod:`agent_bom.graph.drill_materialize`).

Rows live beside the snapshot under ``(tenant_id, scan_id)``: written in the
snapshot's own transaction, cleared when that scan id is rewritten, and purged
with it. A snapshot written before this table existed simply has no rows, and
its drill-downs keep the load path.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Sequence
from typing import Any

from agent_bom.graph.drill_materialize import DrillChild, DrillScope

DRILL_SCOPE_TABLES: tuple[str, ...] = ("graph_drill_children", "graph_drill_scopes")

DRILL_SCOPE_DDL = """\
-- ── Write-time drill-down scopes: one row per large scope, one per direct child ──
CREATE TABLE IF NOT EXISTS graph_drill_scopes (
    tenant_id   TEXT NOT NULL,
    scan_id     TEXT NOT NULL,
    parent_id   TEXT NOT NULL,
    child_count INTEGER NOT NULL,
    edges       TEXT NOT NULL DEFAULT '[]',
    finding_ids TEXT NOT NULL DEFAULT '[]',
    overlap     INTEGER NOT NULL DEFAULT 0,
    edge_blob   BLOB,
    PRIMARY KEY (tenant_id, scan_id, parent_id)
);
CREATE TABLE IF NOT EXISTS graph_drill_children (
    tenant_id           TEXT NOT NULL,
    scan_id             TEXT NOT NULL,
    parent_id           TEXT NOT NULL,
    child_id            TEXT NOT NULL,
    worst_severity_rank INTEGER NOT NULL,
    descendant_count    INTEGER NOT NULL,
    direct_child_count  INTEGER NOT NULL,
    is_container        INTEGER NOT NULL,
    aggregate           TEXT NOT NULL,
    disclosure          TEXT NOT NULL DEFAULT '{}',
    node_index          INTEGER NOT NULL DEFAULT -1,
    members             BLOB,
    occurrences         BLOB,
    PRIMARY KEY (tenant_id, scan_id, parent_id, child_id)
);
-- drill_down's ranking, so a page is an index range rather than a sort of every child.
CREATE INDEX IF NOT EXISTS idx_gdc_rank ON graph_drill_children(
    tenant_id, scan_id, parent_id, worst_severity_rank DESC, descendant_count DESC, child_id
);
-- A named node's own stored roll-up, whichever stored scope lists it.
CREATE INDEX IF NOT EXISTS idx_gdc_child ON graph_drill_children(tenant_id, scan_id, child_id);
"""


def write_drill_scopes(conn: sqlite3.Connection, scopes: Sequence[DrillScope] | None, *, tenant: str, scan: str) -> None:
    if not scopes:
        return
    conn.executemany(
        "INSERT INTO graph_drill_scopes (tenant_id, scan_id, parent_id, child_count, edges, finding_ids, overlap, edge_blob) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ((tenant, scan, *scope_row_values(scope)) for scope in scopes),
    )
    conn.executemany(
        """INSERT INTO graph_drill_children (
               tenant_id, scan_id, parent_id, child_id, worst_severity_rank, descendant_count,
               direct_child_count, is_container, aggregate, disclosure, node_index, members, occurrences
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ((tenant, scan, *row) for row in child_row_values(scopes)),
    )


def read_drill_page(
    conn: sqlite3.Connection,
    *,
    tenant: str,
    scan: str,
    parent_id: str,
    offset: int,
    limit: int | None,
    suppressed: frozenset[str],
) -> dict[str, Any] | None:
    """One ranked page of a stored scope, or None when the scope must take the load path."""
    head = conn.execute(
        "SELECT child_count, edges, overlap, edge_blob FROM graph_drill_scopes WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?",
        (tenant, scan, parent_id),
    ).fetchone()
    if head is None:
        return None
    if suppressed:
        (finding_ids,) = conn.execute(
            "SELECT finding_ids FROM graph_drill_scopes WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?",
            (tenant, scan, parent_id),
        ).fetchone()
        if not suppressed.isdisjoint(json.loads(finding_ids)):
            return None
    rows = conn.execute(
        _PAGE_SQL,
        (tenant, scan, parent_id, -1 if limit is None else limit, max(0, offset)),
    ).fetchall()
    return drill_page(head, rows)


#: The child columns a page reads, in ``drill_page`` order; shared by both backends.
DRILL_CHILD_COLUMNS = (
    "child_id, worst_severity_rank, descendant_count, direct_child_count, is_container, aggregate, node_index, members, occurrences"
)


_PAGE_SQL = (
    f"SELECT {DRILL_CHILD_COLUMNS} FROM graph_drill_children WHERE tenant_id = ? AND scan_id = ? AND parent_id = ? "  # nosec B608 - static columns
    "ORDER BY worst_severity_rank DESC, descendant_count DESC, child_id LIMIT ? OFFSET ?"
)


def drill_page(head: Sequence[Any], rows: Sequence[Sequence[Any]]) -> dict[str, Any]:
    """Decode a scope row ``(child_count, edges, overlap, edge_blob)`` and its ranked child rows; shared by both backends."""
    children = [
        DrillChild(
            child_id=str(row[0]),
            worst_severity_rank=int(row[1]),
            descendant_count=int(row[2]),
            direct_child_count=int(row[3]),
            is_container=bool(row[4]),
            aggregate=json.loads(row[5]),
            node_index=int(row[6]),
            members=bytes(row[7] or b""),
            occurrences=bytes(row[8] or b""),
        )
        for row in rows
    ]
    overlap = bool(head[2])
    edges = json.loads(head[1])
    return {
        "total": int(head[0]),
        "children": children,
        "edges": [] if overlap else edges,
        "overlap": {"vocabulary": edges, "edge_blob": bytes(head[3] or b"")} if overlap else None,
    }


def scope_row_values(scope: DrillScope) -> tuple[Any, ...]:
    """``(parent_id, child_count, edges, finding_ids, overlap, edge_blob)`` for one scope row."""
    edges = scope.vocabulary if scope.overlap else scope.edges
    blob = scope.edge_blob if scope.overlap else None
    return (scope.parent_id, len(scope.children), json.dumps(edges), json.dumps(scope.finding_ids), int(scope.overlap), blob)


def child_row_values(scopes: Sequence[DrillScope]) -> Iterator[tuple[Any, ...]]:
    """One child row's values after ``(tenant_id, scan_id)``, in ``graph_drill_children`` column order."""
    for scope in scopes:
        for child in scope.children:
            yield (
                scope.parent_id,
                child.child_id,
                child.worst_severity_rank,
                child.descendant_count,
                child.direct_child_count,
                int(child.is_container),
                json.dumps(child.aggregate),
                json.dumps(child.disclosure),
                child.node_index,
                child.members or None,
                child.occurrences or None,
            )


__all__ = [
    "DRILL_SCOPE_DDL",
    "DRILL_SCOPE_TABLES",
    "child_row_values",
    "drill_page",
    "read_drill_page",
    "scope_row_values",
    "write_drill_scopes",
]
