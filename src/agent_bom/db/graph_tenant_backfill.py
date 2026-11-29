"""Move legacy blank-tenant graph rows into the default graph tenant."""

from __future__ import annotations

import sqlite3

from agent_bom.db.graph_store_schema import _GRAPH_TENANT_TABLE_KEYS, DEFAULT_GRAPH_TENANT_ID

# ``tenant_id = ''`` on the FTS5 search index reads every row (1.7 s cold at 10^6 nodes); every other table's probe is an
# index seek. Writers always write a tenant, so once a database's search rows are moved they stay moved, and the
# database records that instead of rescanning on every process's first open and every snapshot save.
_SCAN_ONCE_TABLES = frozenset({"graph_node_search"})
_CREATE_BACKFILL_MARKERS = "CREATE TABLE IF NOT EXISTS graph_tenant_backfill (table_name TEXT PRIMARY KEY)"


def _backfill_empty_tenant_ids(conn: sqlite3.Connection, table_keys: dict[str, tuple[str, ...]] | None = None) -> None:
    """Move legacy ``tenant_id = ''`` rows into the default graph tenant.

    When a default-tenant row already exists for the same graph key, keep the
    explicit default row and drop the duplicate legacy row before updating.
    """

    specs = table_keys or _GRAPH_TENANT_TABLE_KEYS
    for table, key_columns in specs.items():
        table_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'virtual') AND name = ?",
            (table,),
        ).fetchone()
        if table_exists is None:
            continue
        scan_once = table in _SCAN_ONCE_TABLES
        if scan_once:
            conn.execute(_CREATE_BACKFILL_MARKERS)
            if conn.execute("SELECT 1 FROM graph_tenant_backfill WHERE table_name = ?", (table,)).fetchone():
                continue
        if key_columns:
            key_match = " AND ".join(f"existing.{column} = {table}.{column}" for column in key_columns)
            conn.execute(
                f"""
                DELETE FROM {table}
                WHERE tenant_id = ''
                  AND EXISTS (
                    SELECT 1
                    FROM {table} existing
                    WHERE existing.tenant_id = ?
                      AND {key_match}
                  )
                """,  # nosec B608 - table/key names are static internal schema metadata
                (DEFAULT_GRAPH_TENANT_ID,),
            )
        conn.execute(
            f"UPDATE {table} SET tenant_id = ? WHERE tenant_id = ''",  # nosec B608 - table names are static internal schema metadata
            (DEFAULT_GRAPH_TENANT_ID,),
        )
        if scan_once:
            # Same transaction as the move: a rolled-back backfill leaves no marker.
            conn.execute("INSERT OR IGNORE INTO graph_tenant_backfill (table_name) VALUES (?)", (table,))


__all__ = ["_backfill_empty_tenant_ids"]
