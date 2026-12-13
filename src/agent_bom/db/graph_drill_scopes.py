"""Storage of write-time drill scopes (see :mod:`agent_bom.graph.drill_materialize`), shared by both backends.

Rows live beside the snapshot under ``(tenant_id, scan_id)``: written in the
snapshot's own transaction, cleared when that scan id is rewritten, purged and
deleted with it. A snapshot written before these tables existed has no rows,
and its reads keep the load path.

The SQL here is written once with ``?`` markers; :class:`DrillReader` rewrites
them for PostgreSQL. ``DRILL_SCOPE_DDL`` is SQLite's; PostgreSQL's DDL lives in
``api/postgres_graph_drill_scopes.py`` and the Alembic revision.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any

from agent_bom.graph.drill_materialize import DrillChild, DrillIndex, DrillScope
from agent_bom.graph.drill_overlap import unpack
from agent_bom.graph.stats_breakdown import STATS_BREAKDOWN_SQL

# Stored aggregates predating fleet containment can omit bound agents.
_ROLLUP_REVISION = 1

#: Children first, so a partial delete never leaves a child without its scope.
DRILL_SCOPE_TABLES: tuple[str, ...] = (
    "graph_drill_children",
    "graph_drill_scopes",
    "graph_drill_finding_ids",
    "graph_drill_findings",
    "graph_drill_contributions",
)

DRILL_SCOPE_DDL = """\
-- ── Write-time drill scopes: one row per large scope (top level: parent ''), one per entry ──
CREATE TABLE IF NOT EXISTS graph_drill_scopes (
    tenant_id    TEXT NOT NULL,
    scan_id      TEXT NOT NULL,
    parent_id    TEXT NOT NULL,
    parent_index INTEGER NOT NULL DEFAULT -1,
    child_count  INTEGER NOT NULL,
    edges        TEXT NOT NULL DEFAULT '[]',
    overlap      INTEGER NOT NULL DEFAULT 0,
    edge_blob    BLOB,
    extra        TEXT NOT NULL DEFAULT '{}',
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
-- Every finding id a suppression could name, by node position: one row per id, not per scope.
CREATE TABLE IF NOT EXISTS graph_drill_finding_ids (
    tenant_id  TEXT NOT NULL,
    scan_id    TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    position   INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, scan_id, finding_id, position)
);
-- Open finding nodes by position, and the issue keys each contributes per holder (-1: the whole node).
CREATE TABLE IF NOT EXISTS graph_drill_findings (
    tenant_id TEXT NOT NULL,
    scan_id   TEXT NOT NULL,
    position  INTEGER NOT NULL,
    node_id   TEXT NOT NULL,
    label     TEXT,
    severity  TEXT,
    PRIMARY KEY (tenant_id, scan_id, position)
);
CREATE TABLE IF NOT EXISTS graph_drill_contributions (
    tenant_id        TEXT NOT NULL,
    scan_id          TEXT NOT NULL,
    finding_position INTEGER NOT NULL,
    holder_position  INTEGER NOT NULL,
    issue_key        TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scan_id, finding_position, holder_position, issue_key)
);
"""

_SCOPE_COLUMNS = "tenant_id, scan_id, parent_id, parent_index, child_count, edges, overlap, edge_blob, extra"
_CHILD_COLUMNS = (
    "tenant_id, scan_id, parent_id, child_id, worst_severity_rank, descendant_count, direct_child_count, is_container, "
    "aggregate, disclosure, node_index, members, occurrences"
)
#: The child columns a page reads, in ``drill_page`` order.
DRILL_CHILD_COLUMNS = (
    "child_id, worst_severity_rank, descendant_count, direct_child_count, is_container, aggregate, node_index, members, occurrences"
)
_PAGE_SQL = (
    f"SELECT {DRILL_CHILD_COLUMNS} FROM graph_drill_children WHERE tenant_id = ? AND scan_id = ? AND parent_id = ? "  # nosec B608 - static columns
    "ORDER BY worst_severity_rank DESC, descendant_count DESC, child_id LIMIT ? OFFSET ?"
)


def _scope_rows(tenant: str, scan: str, index: DrillIndex | Sequence[DrillScope]) -> Iterator[tuple[Any, ...]]:
    top = getattr(index, "top", None)
    for scope in [*index, *([top] if top is not None else [])]:
        edges = scope.vocabulary if scope.overlap else scope.edges
        blob = scope.edge_blob if scope.overlap else None
        yield (
            tenant,
            scan,
            scope.parent_id,
            scope.parent_index,
            len(scope.children),
            json.dumps(edges),
            int(scope.overlap),
            blob,
            json.dumps({**scope.extra, "rollup_revision": _ROLLUP_REVISION}),
        )


def _child_rows(tenant: str, scan: str, index: DrillIndex | Sequence[DrillScope]) -> Iterator[tuple[Any, ...]]:
    top = getattr(index, "top", None)
    for scope in [*index, *([top] if top is not None else [])]:
        for child in scope.children:
            yield (
                tenant,
                scan,
                scope.parent_id,
                child.child_id,
                child.worst_severity_rank,
                child.descendant_count,
                child.direct_child_count,
                int(child.is_container),
                child.aggregate_json,
                child.disclosure_json,
                child.node_index,
                child.members or None,
                child.occurrences or None,
            )


_RELATIONSHIP_COUNTS_READ = {
    "?": "SELECT relationship_counts FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
    "%s": "SELECT relationship_counts FROM graph_snapshots WHERE tenant_id = %s AND scan_id = %s",
}
RELATIONSHIP_COUNTS_SQL = "UPDATE graph_snapshots SET relationship_counts = ? WHERE tenant_id = ? AND scan_id = ?"


def ensure_relationship_counts_column(conn: sqlite3.Connection) -> None:
    """Add the stored read breakdowns to a store's ``graph_snapshots`` created before them (NULL: compute live).

    ``relationship_counts`` serves ``snapshot_stats``, ``stats_breakdown`` its type-filtered form;
    ``path_facet_counts`` the filtered attack-path queue; ``inventory_summary`` the unfiltered inventory summary.
    """
    columns = {row[1] for row in conn.execute("PRAGMA table_info(graph_snapshots)").fetchall()}
    for column in ("relationship_counts", "path_facet_counts", "stats_breakdown", "inventory_summary"):
        if column not in columns:
            conn.execute(f"ALTER TABLE graph_snapshots ADD COLUMN {column} TEXT DEFAULT NULL")  # nosec B608 - fixed names


def stored_relationship_counts(conn: Any, tenant_id: str, scan_id: str, *, marker: str = "?") -> dict[str, int] | None:
    """The unfiltered relationship breakdown stored with the snapshot, or None when it must be computed."""
    sql = _RELATIONSHIP_COUNTS_READ[marker]
    try:
        row = conn.execute(sql, (tenant_id, scan_id)).fetchone()
    except sqlite3.OperationalError:
        return None  # a store not yet migrated
    return {str(key): int(value) for key, value in json.loads(row[0]).items()} if row and row[0] else None


def drill_index_writes(
    tenant: str, scan: str, index: DrillIndex | Sequence[DrillScope] | None
) -> Iterator[tuple[str, Iterable[tuple[Any, ...]]]]:
    """``(INSERT with ? markers, rows)`` per table, for either backend's batch executor."""
    counts = getattr(index, "relationship_counts", None)
    if counts is not None:
        # The snapshot row is written before these rows, in the same transaction.
        yield RELATIONSHIP_COUNTS_SQL, [(json.dumps(counts), tenant, scan)]
    breakdown = getattr(index, "stats_breakdown", None)
    if breakdown is not None:
        yield STATS_BREAKDOWN_SQL, [(breakdown, tenant, scan)]
    if index is None or (not index and getattr(index, "top", None) is None):
        return
    yield f"INSERT INTO graph_drill_scopes ({_SCOPE_COLUMNS}) VALUES ({', '.join('?' * 9)})", _scope_rows(tenant, scan, index)  # nosec B608
    yield f"INSERT INTO graph_drill_children ({_CHILD_COLUMNS}) VALUES ({', '.join('?' * 13)})", _child_rows(tenant, scan, index)  # nosec B608
    finding_ids = getattr(index, "finding_ids", [])
    findings = getattr(index, "findings", [])
    contributions = getattr(index, "contributions", [])
    yield "INSERT INTO graph_drill_finding_ids VALUES (?, ?, ?, ?)", ((tenant, scan, fid, pos) for pos, fid in finding_ids)
    yield "INSERT INTO graph_drill_findings VALUES (?, ?, ?, ?, ?, ?)", ((tenant, scan, *row) for row in findings)
    yield "INSERT INTO graph_drill_contributions VALUES (?, ?, ?, ?, ?)", ((tenant, scan, *row) for row in contributions)


def write_drill_scopes(conn: sqlite3.Connection, index: DrillIndex | Sequence[DrillScope] | None, *, tenant: str, scan: str) -> None:
    for sql, rows in drill_index_writes(tenant, scan, index):
        conn.executemany(sql, rows)


def drill_page(head: Sequence[Any], rows: Sequence[Sequence[Any]]) -> dict[str, Any]:
    """Decode a scope head ``(child_count, edges, overlap, edge_blob, extra)`` and its ranked child rows."""
    children = [
        DrillChild(
            child_id=str(row[0]),
            worst_severity_rank=int(row[1]),
            descendant_count=int(row[2]),
            direct_child_count=int(row[3]),
            is_container=bool(row[4]),
            aggregate_json=str(row[5]),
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
        "extra": json.loads(head[4] or "{}"),
    }


class DrillReader:
    """The stored-scope reads of one snapshot, over one connection and transaction of either backend."""

    def __init__(self, execute: Callable[[str, Sequence[Any]], Any], *, tenant: str, scan: str, postgres: bool = False) -> None:
        self._execute = execute
        self.tenant, self.scan, self.postgres = tenant, scan, postgres

    def rows(self, sql: str, params: Sequence[Any]) -> list[Any]:
        return list(self._execute(sql.replace("?", "%s") if self.postgres else sql, (self.tenant, self.scan, *params)).fetchall())

    def _compatible(self, extra: str) -> bool:
        revision = json.loads(extra or "{}").get("rollup_revision")
        if revision is not None:
            return revision == _ROLLUP_REVISION
        # Legacy snapshots without a fleet have unchanged semantics and can keep their index.
        return not self.rows("SELECT 1 FROM graph_nodes WHERE tenant_id = ? AND scan_id = ? AND entity_type = 'fleet' LIMIT 1", ())

    def current_scope(self, parent_id: str) -> bool:
        """Check aggregate compatibility without loading the edge blob."""
        rows = self.rows("SELECT extra FROM graph_drill_scopes WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?", (parent_id,))
        return bool(rows and self._compatible(rows[0][0]))

    def head(self, parent_id: str) -> Any:
        found = self.rows(
            "SELECT child_count, edges, overlap, edge_blob, extra, parent_index FROM graph_drill_scopes "
            "WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?",
            (parent_id,),
        )
        return found[0] if found and self._compatible(found[0][4]) else None

    def page(self, parent_id: str, head: Any, *, offset: int, limit: int | None) -> dict[str, Any]:
        unlimited = None if self.postgres else -1
        rows = self.rows(_PAGE_SQL, (parent_id, unlimited if limit is None else limit, max(0, offset)))
        return drill_page(head, rows)

    def entries(self, parent_id: str, child_ids: Sequence[str] | None = None) -> list[Any]:
        """``(child_id, node_index, members)`` for a scope's entries (all of them, or the named ones)."""
        sql = "SELECT child_id, node_index, members FROM graph_drill_children WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?"
        if child_ids is None:
            return self.rows(sql, (parent_id,))
        marks = ", ".join("?" for _ in child_ids)
        return self.rows(f"{sql} AND child_id IN ({marks})", (parent_id, *child_ids)) if child_ids else []  # nosec B608 - markers

    def members(self, entries: Iterable[Sequence[Any]], *, parent_index: int = -1) -> set[int]:
        """Node positions in the named entries' subtrees, entries (and the scope node) included."""
        positions: set[int] = {parent_index} if parent_index >= 0 else set()
        for _child, node_index, blob in entries:
            positions.add(int(node_index))
            positions.update(unpack(blob))
        return positions

    def suppressed_positions(self, suppressed: frozenset[str]) -> set[int]:
        """Positions of the nodes carrying any suppressed finding id; read only when a suppression exists."""
        found: set[int] = set()
        ids = sorted(suppressed)
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            marks = ", ".join("?" for _ in chunk)
            sql = f"SELECT position FROM graph_drill_finding_ids WHERE tenant_id = ? AND scan_id = ? AND finding_id IN ({marks})"  # nosec B608
            found.update(int(row[0]) for row in self.rows(sql, chunk))
        return found

    def suppression_touches(self, suppressed: frozenset[str], scope: Callable[[], set[int]]) -> bool:
        """Whether a suppression names a finding inside *scope* (computed only when some position matches)."""
        if not suppressed:
            return False
        hit = self.suppressed_positions(suppressed)
        return bool(hit) and not hit.isdisjoint(scope())

    def findings(self) -> tuple[dict[int, tuple[str, str, str]], list[tuple[int, int, str]]]:
        """Every open finding node ``position -> (node_id, label, severity)`` and its contribution rows."""
        nodes = {
            int(row[0]): (str(row[1]), row[2], row[3])
            for row in self.rows(
                "SELECT position, node_id, label, severity FROM graph_drill_findings WHERE tenant_id = ? AND scan_id = ?", ()
            )
        }
        contributions = [
            (int(row[0]), int(row[1]), str(row[2]))
            for row in self.rows(
                "SELECT finding_position, holder_position, issue_key FROM graph_drill_contributions WHERE tenant_id = ? AND scan_id = ?", ()
            )
        ]
        return nodes, contributions


__all__ = [
    "RELATIONSHIP_COUNTS_SQL",
    "ensure_relationship_counts_column",
    "stored_relationship_counts",
    "DRILL_CHILD_COLUMNS",
    "DRILL_SCOPE_DDL",
    "DRILL_SCOPE_TABLES",
    "DrillReader",
    "drill_index_writes",
    "drill_page",
    "write_drill_scopes",
]
