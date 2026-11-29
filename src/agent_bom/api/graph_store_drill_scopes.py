"""SQLite reads of write-time drill scopes: large scopes, the top level and scope findings without loading the snapshot."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, TypeVar

from agent_bom.api.graph_store_base import SQLiteGraphStoreBase
from agent_bom.db import graph_store as sqlite_graph_store
from agent_bom.db.graph_drill_scopes import DrillReader
from agent_bom.graph import drill_reads
from agent_bom.graph.node import UnifiedNode

_NODE_COLUMNS = """id, entity_type, label, category_uid, class_uid, type_uid,
    status, risk_score, severity, severity_id, first_seen, last_seen,
    attributes, compliance_tags, data_sources, dimensions"""

_T = TypeVar("_T")


class SQLiteDrillScopesMixin(SQLiteGraphStoreBase):
    stores_drill_scopes = True

    def _drill_nodes(self, conn: sqlite3.Connection, *, tenant: str, scan: str, node_ids: set[str]) -> dict[str, UnifiedNode]:
        if not node_ids:
            return {}
        found: dict[str, UnifiedNode] = {}
        ids = sorted(node_ids)
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT {_NODE_COLUMNS} FROM graph_nodes WHERE tenant_id = ? AND scan_id = ? AND id IN ({placeholders})",  # nosec B608 - placeholders only
                [tenant, scan, *chunk],
            ).fetchall()
            found.update((row["id"], self._node_from_row(row)) for row in rows)
        return found

    @contextmanager
    def _drill_reader(
        self, tenant_id: str, scan_id: str
    ) -> Iterator[tuple[DrillReader, Callable[[set[str]], dict[str, UnifiedNode]], str] | None]:
        """One read transaction: the stored rows, the node rows and the snapshot row agree."""
        tenant = sqlite_graph_store.normalize_graph_tenant_id(tenant_id)
        conn = self._open_ro_conn()
        if conn is None:
            yield None
            return
        try:
            conn.execute("BEGIN")
            scan, created_at = sqlite_graph_store._resolve_snapshot(conn, tenant_id=tenant, scan_id=scan_id)
            if not scan:
                yield None
                return
            reader = DrillReader(conn.execute, tenant=tenant, scan=scan)

            def fetch(ids: set[str]) -> dict[str, UnifiedNode]:
                return self._drill_nodes(conn, tenant=tenant, scan=scan, node_ids=ids)

            yield reader, fetch, created_at
        finally:
            conn.close()

    def _stored(self, tenant_id: str, scan_id: str, read: Callable[[DrillReader, Any, str], _T]) -> _T | None:
        with self._drill_reader(tenant_id, scan_id) as opened:
            if opened is None:
                return None
            try:
                return read(*opened)
            except sqlite3.OperationalError:
                return None  # a store not yet migrated has no scopes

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
        """The unfiltered drill-down payload for a stored scope; None means take the load path."""
        return self._stored(
            tenant_id,
            scan_id,
            lambda reader, fetch, created_at: drill_reads.read_drill(
                reader, fetch, node_id=node_id, created_at=created_at, offset=offset, limit=limit, suppressed=suppressed_finding_ids
            ),
        )

    def stored_top_level(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        offset: int = 0,
        limit: int | None = None,
        suppressed_finding_ids: frozenset[str] = frozenset(),
    ) -> dict[str, Any] | None:
        """The unfiltered top-level roll-up payload; None means take the load path."""
        return self._stored(
            tenant_id,
            scan_id,
            lambda reader, fetch, created_at: drill_reads.read_top_level(
                reader, fetch, created_at=created_at, offset=offset, limit=limit, suppressed=suppressed_finding_ids
            ),
        )

    def stored_node_aggregates(
        self, *, tenant_id: str = "", scan_id: str = "", node_ids: list[str], suppressed_finding_ids: frozenset[str] = frozenset()
    ) -> list[dict[str, Any]] | None:
        """``/graph/node-aggregates`` rows when every node is a stored child of one scope; None means take the load path."""
        return self._stored(
            tenant_id,
            scan_id,
            lambda reader, fetch, _created: drill_reads.read_node_aggregates(
                reader, fetch, node_ids=node_ids, suppressed=suppressed_finding_ids
            ),
        )

    def stored_scope_findings(
        self,
        *,
        tenant_id: str = "",
        scan_id: str = "",
        node_id: str,
        exclude_node_ids: tuple[str, ...] = (),
        suppressed_finding_ids: frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]] | None:
        """``/graph/scope-findings`` rows for a stored scope; None means take the load path."""
        return self._stored(
            tenant_id,
            scan_id,
            lambda reader, _fetch, _created: drill_reads.read_scope_findings(
                reader, node_id=node_id, excluded=exclude_node_ids, suppressed=suppressed_finding_ids
            ),
        )


__all__ = ["SQLiteDrillScopesMixin"]
