"""PostgreSQL storage and reads for write-time drill-down scopes (see :mod:`agent_bom.graph.drill_materialize`).

Same rows and rules as the SQLite store (:mod:`agent_bom.db.graph_drill_scopes`).
``child_id`` is collated ``"C"`` so the page order is the byte order Python's
``drill_down`` sorts ids by, not the database's locale order.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from agent_bom.db.graph_drill_scopes import DRILL_CHILD_COLUMNS, child_row_values, drill_page, scope_row_values
from agent_bom.db.graph_store import normalize_graph_tenant_id
from agent_bom.graph.drill_materialize import DrillScope
from agent_bom.graph.drill_stored import drill_payload_from_page, sibling_parent, stored_node_aggregate_rows
from agent_bom.graph.node import UnifiedNode

from .postgres_common import _tenant_connection
from .postgres_graph_support import _execute_many_batched
from .postgres_graph_traversal import PostgresGraphTraversalMixin

DRILL_SCOPE_PG_TABLES: tuple[str, ...] = ("graph_drill_children", "graph_drill_scopes")

DRILL_SCOPE_PG_DDL: tuple[str, ...] = (
    """
                CREATE TABLE IF NOT EXISTS graph_drill_scopes (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    parent_id TEXT NOT NULL,
                    child_count INTEGER NOT NULL,
                    edges TEXT NOT NULL DEFAULT '[]',
                    finding_ids TEXT NOT NULL DEFAULT '[]',
                    overlap INTEGER NOT NULL DEFAULT 0,
                    edge_blob BYTEA,
                    PRIMARY KEY (tenant_id, scan_id, parent_id)
                )
                """,
    """
                CREATE TABLE IF NOT EXISTS graph_drill_children (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    parent_id TEXT NOT NULL,
                    child_id TEXT COLLATE "C" NOT NULL,
                    worst_severity_rank INTEGER NOT NULL,
                    descendant_count INTEGER NOT NULL,
                    direct_child_count INTEGER NOT NULL,
                    is_container INTEGER NOT NULL,
                    aggregate TEXT NOT NULL,
                    disclosure TEXT NOT NULL DEFAULT '{}',
                    node_index INTEGER NOT NULL DEFAULT -1,
                    members BYTEA,
                    occurrences BYTEA,
                    PRIMARY KEY (tenant_id, scan_id, parent_id, child_id)
                )
                """,
    "CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_rank "
    "ON graph_drill_children(tenant_id, scan_id, parent_id, worst_severity_rank DESC, descendant_count DESC, child_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_child ON graph_drill_children(tenant_id, scan_id, child_id)",
)

_NODE_SELECT = """SELECT id, entity_type, label, category_uid, class_uid, type_uid,
    status, risk_score, severity, severity_id, first_seen, last_seen,
    attributes, compliance_tags, data_sources, dimensions
FROM graph_nodes WHERE tenant_id = %s AND scan_id = %s AND id = ANY(%s)"""


_PAGE_SQL = (
    f"SELECT {DRILL_CHILD_COLUMNS} FROM graph_drill_children WHERE tenant_id = %s AND scan_id = %s AND parent_id = %s "  # nosec B608 - static columns
    "ORDER BY worst_severity_rank DESC, descendant_count DESC, child_id LIMIT %s OFFSET %s"
)


def write_drill_scopes_pg(conn: Any, scopes: Sequence[DrillScope] | None, *, tenant: str, scan: str, batch_size: int) -> None:
    if not scopes:
        return
    _execute_many_batched(
        conn,
        "INSERT INTO graph_drill_scopes (tenant_id, scan_id, parent_id, child_count, edges, finding_ids, overlap, edge_blob) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        ((tenant, scan, *scope_row_values(scope)) for scope in scopes),
        batch_size=batch_size,
    )
    _execute_many_batched(
        conn,
        """INSERT INTO graph_drill_children (
               tenant_id, scan_id, parent_id, child_id, worst_severity_rank, descendant_count,
               direct_child_count, is_container, aggregate, disclosure, node_index, members, occurrences
           ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        ((tenant, scan, *row) for row in child_row_values(scopes)),
        batch_size=batch_size,
    )


def _read_page(conn: Any, *, tenant: str, scan: str, parent_id: str, offset: int, limit: int | None, suppressed: frozenset[str]) -> Any:
    head = conn.execute(
        "SELECT child_count, edges, overlap, edge_blob, finding_ids FROM graph_drill_scopes "
        "WHERE tenant_id = %s AND scan_id = %s AND parent_id = %s",
        (tenant, scan, parent_id),
    ).fetchone()
    if head is None or (suppressed and not suppressed.isdisjoint(json.loads(head[4]))):
        return None
    rows = conn.execute(
        _PAGE_SQL,
        (tenant, scan, parent_id, limit, max(0, offset)),
    ).fetchall()
    return drill_page(head, rows)


class PostgresDrillScopesMixin(PostgresGraphTraversalMixin):
    stores_drill_scopes = True

    def stored_drill_down(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        node_id: str,
        offset: int = 0,
        limit: int | None = None,
        suppressed_finding_ids: frozenset[str] = frozenset(),
    ) -> dict[str, Any] | None:
        """The unfiltered drill-down payload for a materialized scope; None means take the load path."""
        tenant = normalize_graph_tenant_id(tenant_id)
        scan = scan_id or self.latest_snapshot_id(tenant_id=tenant)
        if not scan:
            return None
        # One snapshot of the page, its node rows and the snapshot row.
        with _tenant_connection(self._pool, repeatable_read=True) as conn:
            snapshot = conn.execute(
                "SELECT created_at FROM graph_snapshots WHERE tenant_id = %s AND scan_id = %s", (tenant, scan)
            ).fetchone()
            if snapshot is None:
                return None
            page = _read_page(
                conn, tenant=tenant, scan=scan, parent_id=node_id, offset=offset, limit=limit, suppressed=suppressed_finding_ids
            )

            def fetch(ids: set[str]) -> dict[str, UnifiedNode]:
                rows = conn.execute(_NODE_SELECT, (tenant, scan, sorted(ids))).fetchall()
                return {row[0]: self._node_from_row(row) for row in rows}

            return drill_payload_from_page(
                page, fetch, node_id=node_id, scan_id=scan, tenant_id=tenant, created_at=str(snapshot[0]), offset=offset, limit=limit
            )

    def stored_node_aggregates(
        self, *, tenant_id: str = "", scan_id: str = "", node_ids: list[str], suppressed_finding_ids: frozenset[str] = frozenset()
    ) -> list[dict[str, Any]] | None:
        """``/graph/node-aggregates`` rows when every node is a stored child of one scope; None means take the load path."""
        tenant = normalize_graph_tenant_id(tenant_id)
        scan = scan_id or self.latest_snapshot_id(tenant_id=tenant)
        if not scan or not node_ids:
            return None
        with _tenant_connection(self._pool, repeatable_read=True) as conn:
            rows = conn.execute(
                "SELECT parent_id, child_id, aggregate, disclosure FROM graph_drill_children "
                "WHERE tenant_id = %s AND scan_id = %s AND child_id = ANY(%s)",
                (tenant, scan, list(node_ids)),
            ).fetchall()
            parent = sibling_parent(node_ids, rows)
            if parent is None:
                return None
            if suppressed_finding_ids:
                head = conn.execute(
                    "SELECT finding_ids FROM graph_drill_scopes WHERE tenant_id = %s AND scan_id = %s AND parent_id = %s",
                    (tenant, scan, parent),
                ).fetchone()
                if head is None or not suppressed_finding_ids.isdisjoint(json.loads(head[0])):
                    return None
            node_rows = conn.execute(_NODE_SELECT, (tenant, scan, sorted(node_ids))).fetchall()
            nodes = {row[0]: self._node_from_row(row) for row in node_rows}
            return stored_node_aggregate_rows(node_ids, rows, parent, nodes)


__all__ = ["DRILL_SCOPE_PG_DDL", "DRILL_SCOPE_PG_TABLES", "PostgresDrillScopesMixin", "write_drill_scopes_pg"]
