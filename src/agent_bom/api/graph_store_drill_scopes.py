"""SQLite reads of write-time drill-down scopes: a large scope's page without loading the snapshot."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from agent_bom.api.graph_store_base import SQLiteGraphStoreBase
from agent_bom.db import graph_store as sqlite_graph_store
from agent_bom.db.graph_drill_scopes import read_drill_page
from agent_bom.graph.drill_stored import drill_payload_from_page, sibling_parent, stored_node_aggregate_rows
from agent_bom.graph.node import UnifiedNode

_NODE_COLUMNS = """id, entity_type, label, category_uid, class_uid, type_uid,
    status, risk_score, severity, severity_id, first_seen, last_seen,
    attributes, compliance_tags, data_sources, dimensions"""


class SQLiteDrillScopesMixin(SQLiteGraphStoreBase):
    stores_drill_scopes = True

    def _drill_nodes(self, conn: sqlite3.Connection, *, tenant: str, scan: str, node_ids: set[str]) -> dict[str, UnifiedNode]:
        if not node_ids:
            return {}
        placeholders = ",".join("?" for _ in node_ids)
        rows = conn.execute(
            f"SELECT {_NODE_COLUMNS} FROM graph_nodes WHERE tenant_id = ? AND scan_id = ? AND id IN ({placeholders})",  # nosec B608 - placeholders only
            [tenant, scan, *node_ids],
        ).fetchall()
        return {row["id"]: self._node_from_row(row) for row in rows}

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
        tenant = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            # One read transaction: the page, its node rows and the snapshot row agree.
            conn.execute("BEGIN")
            scan, created_at = sqlite_graph_store._resolve_snapshot(conn, tenant_id=tenant, scan_id=scan_id)
            if not scan:
                return None
            try:
                page = read_drill_page(
                    conn, tenant=tenant, scan=scan, parent_id=node_id, offset=offset, limit=limit, suppressed=suppressed_finding_ids
                )
            except sqlite3.OperationalError:
                return None  # a store not yet migrated has no scopes
            return drill_payload_from_page(
                page,
                lambda ids: self._drill_nodes(conn, tenant=tenant, scan=scan, node_ids=ids),
                node_id=node_id,
                scan_id=scan,
                tenant_id=tenant,
                created_at=created_at,
                offset=offset,
                limit=limit,
            )
        finally:
            conn.close()

    def stored_node_aggregates(
        self, *, tenant_id: str = "", scan_id: str = "", node_ids: list[str], suppressed_finding_ids: frozenset[str] = frozenset()
    ) -> list[dict[str, Any]] | None:
        """``/graph/node-aggregates`` rows when every node is a stored child of one scope; None means take the load path."""
        tenant = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn() if node_ids else None
        if conn is None:
            return None
        try:
            conn.execute("BEGIN")
            scan, _created_at = sqlite_graph_store._resolve_snapshot(conn, tenant_id=tenant, scan_id=scan_id)
            marks = ",".join("?" for _ in node_ids)
            try:
                rows = conn.execute(
                    f"SELECT parent_id, child_id, aggregate, disclosure FROM graph_drill_children "  # nosec B608 - placeholders only
                    f"WHERE tenant_id = ? AND scan_id = ? AND child_id IN ({marks})",
                    (tenant, scan, *node_ids),
                ).fetchall()
            except sqlite3.OperationalError:
                return None
            parent = sibling_parent(node_ids, rows)
            if parent is None:
                return None
            if suppressed_finding_ids:
                (finding_ids,) = conn.execute(
                    "SELECT finding_ids FROM graph_drill_scopes WHERE tenant_id = ? AND scan_id = ? AND parent_id = ?",
                    (tenant, scan, parent),
                ).fetchone()
                if not suppressed_finding_ids.isdisjoint(json.loads(finding_ids)):
                    return None
            nodes = self._drill_nodes(conn, tenant=tenant, scan=scan, node_ids=set(node_ids))
            return stored_node_aggregate_rows(node_ids, rows, parent, nodes)
        finally:
            conn.close()


__all__ = ["SQLiteDrillScopesMixin"]
