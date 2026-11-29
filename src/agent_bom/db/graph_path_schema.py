"""SQLite schema steps for the stored-path columns and indexes the read paths beyond the queue rely on."""

from __future__ import annotations

import sqlite3

# Fix-first reads: ranked head (covering remediation_binding, which follows path_json), groups, crown-jewel paths.
FIX_FIRST_INDEX_DDL = (
    "DROP INDEX IF EXISTS idx_gap_fix_first",
    "CREATE INDEX IF NOT EXISTS idx_gap_fix_first_binding ON graph_attack_paths(tenant_id, scan_id, fix_first_rank, remediation_binding)",
    "CREATE INDEX IF NOT EXISTS idx_gap_presentation ON graph_attack_paths(tenant_id, scan_id, presentation_index, fix_first_rank)",
    "CREATE INDEX IF NOT EXISTS idx_gap_crown_jewel ON graph_attack_paths(tenant_id, scan_id, rank_index) WHERE target_crown_jewel = 1",
)


def upgrade_fix_first_paths(conn: sqlite3.Connection, columns: set[str]) -> None:
    """Impact-depth target index plus the fix-first columns and indexes, on new and existing stores alike."""
    conn.execute("CREATE INDEX IF NOT EXISTS idx_gap_target ON graph_attack_paths(tenant_id, scan_id, target_node, hop_count)")
    for column in ("fix_first_rank", "presentation_index", "target_crown_jewel"):
        if column not in columns:
            conn.execute(f"ALTER TABLE graph_attack_paths ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")  # nosec B608 - fixed names
    if "remediation_binding" not in columns:
        conn.execute("ALTER TABLE graph_attack_paths ADD COLUMN remediation_binding TEXT NOT NULL DEFAULT ''")
    for statement in FIX_FIRST_INDEX_DDL:
        conn.execute(statement)


__all__ = ["FIX_FIRST_INDEX_DDL", "upgrade_fix_first_paths"]
