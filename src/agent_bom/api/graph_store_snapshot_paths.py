"""SQLite reads of snapshot-materialized attack paths."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from agent_bom.api.graph_store_drill_scopes import SQLiteDrillScopesMixin
from agent_bom.db import graph_store as sqlite_graph_store
from agent_bom.db.graph_stored_path_reads import stored_fix_first_index
from agent_bom.graph.fix_first_index import StoredFixFirstIndex
from agent_bom.graph.snapshot_path_facets import StoredKevSlice, decode_facet_counts, kev_page_rows, queue_page_rows
from agent_bom.graph.snapshot_paths import (
    StoredPathSet,
    StoredQueuePage,
    path_from_json,
    stored_path_count,
    stored_path_summary,
    stored_paths_current,
)
from agent_bom.graph.snapshot_vendor_paths import CROSSING_SQL, StoredCrossVendorPage, ordered_pairs, page_sql, vendor_filter_sql


def _queue(
    rows: Any, status: dict[str, Any], facets: Any, filters: dict[str, Any], offset: int, limit: int
) -> tuple[list[Any], int, int, int]:
    page, total, snapshot_total = queue_page_rows(
        rows, marker="?", snapshot_total=stored_path_count(status), facets=facets, filters=filters, offset=offset, limit=limit
    )
    return page, total, snapshot_total, snapshot_total


class SQLiteSnapshotPathsMixin(SQLiteDrillScopesMixin):
    stores_snapshot_paths = True

    def snapshot_attack_paths(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        source_ids: set[str] | None = None,
    ) -> StoredPathSet | None:
        """Ranked stored paths, or ``None`` when the snapshot has no current index."""
        tenant_id = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            effective_scan_id = scan_id or sqlite_graph_store.latest_snapshot_id(conn, tenant_id=tenant_id)
            row = conn.execute(
                "SELECT created_at, analysis_status FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
                (tenant_id, effective_scan_id),
            ).fetchone()
            if row is None or not stored_paths_current(json.loads(row["analysis_status"] or "{}")):
                return None
            sql = "SELECT path_json FROM graph_attack_paths WHERE tenant_id = ? AND scan_id = ?"
            params: list[str] = [tenant_id, effective_scan_id]
            if source_ids is not None:
                if not source_ids:
                    return StoredPathSet(effective_scan_id, str(row["created_at"]), [])
                sql += f" AND source_node IN ({','.join('?' for _ in source_ids)})"
                params.extend(sorted(source_ids))
            rows = conn.execute(sql + " ORDER BY rank_index", params).fetchall()  # nosec B608 - placeholders only
            return StoredPathSet(effective_scan_id, str(row["created_at"]), [path_from_json(item["path_json"]) for item in rows])
        except sqlite3.OperationalError:
            return None
        finally:
            conn.close()

    def snapshot_fix_first_index(
        self, *, tenant_id: str = "", scan_id: str = "", groups: int, head: int, jewel_limit: int
    ) -> StoredFixFirstIndex | None:
        """The fix-first view's indexed reads, or ``None`` when the snapshot cannot answer from its index."""
        tenant_id = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            effective_scan_id = scan_id or sqlite_graph_store.latest_snapshot_id(conn, tenant_id=tenant_id)
            conn.execute("BEGIN")
            return stored_fix_first_index(
                conn, tenant_id=tenant_id, scan_id=effective_scan_id, groups=groups, head=head, jewel_limit=jewel_limit, ph="?"
            )
        except sqlite3.OperationalError:
            return None
        finally:
            conn.close()

    def snapshot_path_summary(self, *, tenant_id: str = "", scan_id: str = "") -> tuple[int, float] | None:
        """``(path count, max composite risk)`` of the queue index, or ``None`` without a current index."""
        tenant_id = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            effective_scan_id = scan_id or sqlite_graph_store.latest_snapshot_id(conn, tenant_id=tenant_id)
            row = conn.execute(
                "SELECT analysis_status FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
                (tenant_id, effective_scan_id),
            ).fetchone()
            status = json.loads(row["analysis_status"] or "{}") if row is not None else {}
            if row is None or not stored_paths_current(status):
                return None
            stamped = stored_path_summary(status)
            if stamped is not None:
                return stamped
            count, max_risk = conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(composite_risk), 0.0) FROM graph_attack_paths WHERE tenant_id = ? AND scan_id = ?",
                (tenant_id, effective_scan_id),
            ).fetchone()
            return int(count), float(max_risk)
        except sqlite3.OperationalError:
            return None
        finally:
            conn.close()

    def snapshot_queue_page(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        offset: int = 0,
        limit: int = 100,
        min_severity: str | None = None,
        has_credential: bool | None = None,
        source_type: str | None = None,
    ) -> StoredQueuePage | None:
        """One queue page in stored queue order, or ``None`` without a current index."""
        filters = {"min_severity": min_severity, "has_credential": has_credential, "source_type": source_type}
        return self._stored_queue(tenant_id, scan_id, lambda rows, status, facets: _queue(rows, status, facets, filters, offset, limit))

    def snapshot_kev_page(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        kev: bool,
        cap: int,
        offset: int = 0,
        limit: int = 100,
        min_severity: str | None = None,
        has_credential: bool | None = None,
        source_type: str | None = None,
    ) -> StoredKevSlice | None:
        """The KEV slice of the first ``cap`` filtered queue paths; ``None`` without stored facets."""
        filters = {"min_severity": min_severity, "has_credential": has_credential, "source_type": source_type}

        def read(rows: Any, status: dict[str, Any], facets: Any) -> tuple[list[Any], int, int, int] | None:
            if facets is None:
                return None
            page, total, filtered = kev_page_rows(
                rows, marker="?", facets=facets, filters=filters, kev=kev, cap=cap, offset=offset, limit=limit
            )
            return page, total, filtered, stored_path_count(status) or sum(facets.values())

        found = self._stored_queue(tenant_id, scan_id, read, kev=True)
        return found if found is None or isinstance(found, StoredKevSlice) else None

    def _stored_queue(self, tenant_id: str, scan_id: str, read: Any, *, kev: bool = False) -> Any:
        tenant_id = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            effective_scan_id = scan_id or sqlite_graph_store.latest_snapshot_id(conn, tenant_id=tenant_id)
            row = conn.execute(
                "SELECT created_at, analysis_status, path_facet_counts FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
                (tenant_id, effective_scan_id),
            ).fetchone()
            status = json.loads(row["analysis_status"] or "{}") if row is not None else {}
            if row is None or not stored_paths_current(status):
                return None

            def rows(sql: str, params: Any) -> list[Any]:
                return conn.execute(sql, (tenant_id, effective_scan_id, *params)).fetchall()

            found = read(rows, status, decode_facet_counts(row["path_facet_counts"]))
            if found is None:
                return None
            page, total, second, third = found
            paths = [path_from_json(item) for item in page]
            if kev:
                return StoredKevSlice(effective_scan_id, str(row["created_at"]), paths, int(total), int(second), int(third))
            return StoredQueuePage(effective_scan_id, str(row["created_at"]), paths, int(total), int(second))
        except sqlite3.OperationalError:
            return None
        finally:
            conn.close()

    def snapshot_cross_vendor_page(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        offset: int = 0,
        limit: int = 100,
        source_vendor: str | None = None,
        target_vendor: str | None = None,
    ) -> StoredCrossVendorPage | None:
        """Cross-vendor rows in stored queue order with whole-snapshot pair facets; ``None`` without a current index."""
        tenant_id = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            return None
        try:
            effective_scan_id = scan_id or sqlite_graph_store.latest_snapshot_id(conn, tenant_id=tenant_id)
            row = conn.execute(
                "SELECT created_at, analysis_status FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?",
                (tenant_id, effective_scan_id),
            ).fetchone()
            status = json.loads(row["analysis_status"] or "{}") if row is not None else {}
            if row is None or not stored_paths_current(status):
                return None
            scope = "FROM graph_attack_paths WHERE tenant_id = ? AND scan_id = ?"
            key = (tenant_id, effective_scan_id)
            where, params = vendor_filter_sql(placeholder="?", source_vendor=source_vendor, target_vendor=target_vendor)
            snapshot_total = stored_path_count(status)
            if snapshot_total is None:
                snapshot_total = conn.execute(f"SELECT COUNT(*) {scope}", key).fetchone()[0]  # nosec B608 - static predicates
            total = conn.execute(f"SELECT COUNT(*) {scope}{where}", (*key, *params)).fetchone()[0]  # nosec B608
            pairs = conn.execute(
                f"SELECT source_vendor, target_vendor, COUNT(*) {scope}{CROSSING_SQL} GROUP BY source_vendor, target_vendor",  # nosec B608
                key,
            ).fetchall()
            rows = (
                conn.execute(page_sql(placeholder="?", where=where), (*key, *key, *params, limit, offset)).fetchall()
                if offset < total
                else []
            )
            paths = [path_from_json(item["path_json"]) for item in rows]
            return StoredCrossVendorPage(
                effective_scan_id, str(row["created_at"]), paths, int(total), int(snapshot_total), ordered_pairs([tuple(p) for p in pairs])
            )
        except sqlite3.OperationalError:
            return None
        finally:
            conn.close()
