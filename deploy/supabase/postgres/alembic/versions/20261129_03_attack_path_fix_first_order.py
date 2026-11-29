"""Store each attack path's fix-first rank, presentation group, crown-jewel target and remediation binding.

The fix-first view ranked and grouped every stored path of a snapshot on each
uncached request, which needed every path's hop nodes and so the whole
snapshot. Persistence now fixes that order per path. Rows written before this
revision default to 0 and belong to snapshots whose paths status does not
record the fix-first index, so readers keep computing the view as before.

Revision ID: 20261129_03
Revises: 20261129_02
"""

from __future__ import annotations

from alembic import op

revision = "20261129_03"
down_revision = "20261129_02"
branch_labels = None
depends_on = None

_INDEXES = (
    ("idx_pg_graph_attack_paths_fix_first", "(tenant_id, scan_id, fix_first_rank)", ""),
    ("idx_pg_graph_attack_paths_presentation", "(tenant_id, scan_id, presentation_index, fix_first_rank)", ""),
    ("idx_pg_graph_attack_paths_crown_jewel", "(tenant_id, scan_id, rank_index)", " WHERE target_crown_jewel = 1"),
)


def upgrade() -> None:
    for column in ("fix_first_rank", "presentation_index", "target_crown_jewel"):
        op.execute(f"ALTER TABLE public.graph_attack_paths ADD COLUMN IF NOT EXISTS {column} INTEGER NOT NULL DEFAULT 0")
    op.execute("ALTER TABLE public.graph_attack_paths ADD COLUMN IF NOT EXISTS remediation_binding TEXT NOT NULL DEFAULT ''")
    op.execute("""
        UPDATE control_plane_schema_versions SET version=13,updated_at=now()
        WHERE component='graph' AND version=12
    """)
    with op.get_context().autocommit_block():
        for name, columns, predicate in _INDEXES:
            op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON public.graph_attack_paths {columns}{predicate}")


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name, _columns, _predicate in _INDEXES:
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS public.{name}")
    for column in ("remediation_binding", "target_crown_jewel", "presentation_index", "fix_first_rank"):
        op.execute(f"ALTER TABLE public.graph_attack_paths DROP COLUMN IF EXISTS {column}")
    op.execute("UPDATE control_plane_schema_versions SET version=12,updated_at=now() WHERE component='graph' AND version=13")
