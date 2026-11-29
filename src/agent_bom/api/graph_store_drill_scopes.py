"""SQLite reads of write-time drill-down scopes: a large scope's page without loading the snapshot."""

from __future__ import annotations

import sqlite3
from typing import Any

from agent_bom.api.graph_store_base import SQLiteGraphStoreBase
from agent_bom.db import graph_store as sqlite_graph_store
from agent_bom.db.graph_drill_scopes import read_drill_page
from agent_bom.graph.drill_stored import context_link_ids, stored_drill_payload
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
            if page is None:
                return None
            nodes = self._drill_nodes(conn, tenant=tenant, scan=scan, node_ids={node_id, *(child.child_id for child in page["children"])})
            if node_id not in nodes or any(child.child_id not in nodes for child in page["children"]):
                return None
            linked = context_link_ids(list(nodes.values())) - set(nodes)
            nodes.update(self._drill_nodes(conn, tenant=tenant, scan=scan, node_ids=linked))
            return stored_drill_payload(
                scan_id=scan,
                tenant_id=tenant,
                created_at=created_at,
                parent=nodes[node_id],
                page=page["children"],
                nodes=nodes,
                total=page["total"],
                edges=page["edges"],
                offset=offset,
                limit=limit,
            )
        finally:
            conn.close()


__all__ = ["SQLiteDrillScopesMixin"]
