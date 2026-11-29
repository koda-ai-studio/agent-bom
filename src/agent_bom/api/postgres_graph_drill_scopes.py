"""PostgreSQL storage and reads for write-time drill scopes (see :mod:`agent_bom.graph.drill_materialize`).

Same rows, SQL and rules as the SQLite store (:mod:`agent_bom.db.graph_drill_scopes`).
``child_id`` is collated ``"C"`` so the page order is the byte order Python's
``drill_down`` sorts ids by, not the database's locale order.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any, TypeVar

from agent_bom.db.graph_drill_scopes import DRILL_SCOPE_TABLES, DrillReader, drill_index_writes
from agent_bom.db.graph_store import normalize_graph_tenant_id
from agent_bom.graph import drill_reads
from agent_bom.graph.drill_materialize import DrillScope
from agent_bom.graph.node import UnifiedNode

from .postgres_common import _tenant_connection
from .postgres_graph_support import _execute_many_batched
from .postgres_graph_traversal import PostgresGraphTraversalMixin

DRILL_SCOPE_PG_TABLES: tuple[str, ...] = DRILL_SCOPE_TABLES

DRILL_SCOPE_PG_DDL: tuple[str, ...] = (
    """
                CREATE TABLE IF NOT EXISTS graph_drill_scopes (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    parent_id TEXT NOT NULL,
                    parent_index INTEGER NOT NULL DEFAULT -1,
                    child_count INTEGER NOT NULL,
                    edges TEXT NOT NULL DEFAULT '[]',
                    overlap INTEGER NOT NULL DEFAULT 0,
                    edge_blob BYTEA,
                    extra TEXT NOT NULL DEFAULT '{}',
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
    """
                CREATE TABLE IF NOT EXISTS graph_drill_finding_ids (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, scan_id, finding_id, position)
                )
                """,
    """
                CREATE TABLE IF NOT EXISTS graph_drill_findings (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    label TEXT,
                    severity TEXT,
                    PRIMARY KEY (tenant_id, scan_id, position)
                )
                """,
    """
                CREATE TABLE IF NOT EXISTS graph_drill_contributions (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scan_id TEXT NOT NULL,
                    finding_position INTEGER NOT NULL,
                    holder_position INTEGER NOT NULL,
                    issue_key TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, scan_id, finding_position, holder_position, issue_key)
                )
                """,
    # The unfiltered snapshot_stats relationship breakdown, stored at write time (NULL: compute it live).
    "ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS relationship_counts TEXT",
    # Filtered attack-path queue: per-facet path counts written with the path rows, and the KEV facet.
    "ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS path_facet_counts TEXT",
    # Per-entity-type node, severity and edge counts: type-filtered snapshot_stats (NULL: compute live).
    "ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS stats_breakdown TEXT",
    # The unfiltered inventory summary's counts, recorded by the transaction that writes the snapshot.
    "ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS inventory_summary TEXT",
    "ALTER TABLE graph_attack_paths ADD COLUMN IF NOT EXISTS is_kev INTEGER NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS idx_pg_graph_attack_paths_facets "
    "ON graph_attack_paths(tenant_id, scan_id, queue_rank, severity_rank, has_credential, is_kev, source_type)",
    "CREATE INDEX IF NOT EXISTS idx_pg_graph_attack_paths_kev "
    "ON graph_attack_paths(tenant_id, scan_id, is_kev, queue_rank, severity_rank, has_credential, source_type)",
)

_NODE_SELECT = """SELECT id, entity_type, label, category_uid, class_uid, type_uid,
    status, risk_score, severity, severity_id, first_seen, last_seen,
    attributes, compliance_tags, data_sources, dimensions
FROM graph_nodes WHERE tenant_id = %s AND scan_id = %s AND id = ANY(%s)"""

_T = TypeVar("_T")


def write_drill_scopes_pg(conn: Any, scopes: Sequence[DrillScope] | None, *, tenant: str, scan: str, batch_size: int) -> None:
    for sql, rows in drill_index_writes(tenant, scan, scopes):
        _execute_many_batched(conn, sql.replace("?", "%s"), rows, batch_size=batch_size)


class PostgresDrillScopesMixin(PostgresGraphTraversalMixin):
    stores_drill_scopes = True

    @contextmanager
    def _drill_reader(
        self, tenant_id: str, scan_id: str
    ) -> Iterator[tuple[DrillReader, Callable[[set[str]], dict[str, UnifiedNode]], str] | None]:
        tenant = normalize_graph_tenant_id(tenant_id)
        scan = scan_id or self.latest_snapshot_id(tenant_id=tenant)
        if not scan:
            yield None
            return
        # One snapshot of the stored rows, the node rows and the snapshot row.
        with _tenant_connection(self._pool, repeatable_read=True) as conn:
            snapshot = conn.execute(
                "SELECT created_at FROM graph_snapshots WHERE tenant_id = %s AND scan_id = %s", (tenant, scan)
            ).fetchone()
            if snapshot is None:
                yield None
                return

            def fetch(ids: set[str]) -> dict[str, UnifiedNode]:
                rows = conn.execute(_NODE_SELECT, (tenant, scan, sorted(ids))).fetchall() if ids else []
                return {row[0]: self._node_from_row(row) for row in rows}

            yield DrillReader(conn.execute, tenant=tenant, scan=scan, postgres=True), fetch, str(snapshot[0])

    def _stored(self, tenant_id: str, scan_id: str, read: Callable[[DrillReader, Any, str], _T]) -> _T | None:
        with self._drill_reader(tenant_id, scan_id) as opened:
            return None if opened is None else read(*opened)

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


__all__ = ["DRILL_SCOPE_PG_DDL", "DRILL_SCOPE_PG_TABLES", "PostgresDrillScopesMixin", "write_drill_scopes_pg"]
