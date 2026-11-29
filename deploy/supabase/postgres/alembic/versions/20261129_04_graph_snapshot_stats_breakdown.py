"""Store each snapshot's per-entity-type counts and its unfiltered inventory summary counts.

``snapshot_stats`` with an entity-type filter (the graph page's canvas read)
grouped the filtered nodes twice and counted every edge of the snapshot with
two membership lookups each. Persistence now writes the breakdown beside the
snapshot row, so a type filter is a sum over it. Snapshots written before
this revision have NULL and keep the live queries. ``inventory_summary``
holds the unfiltered inventory facets, total and finding count, stamped after
the snapshot commits with the read revision they describe.

Revision ID: 20261129_04
Revises: 20261129_03
"""

from __future__ import annotations

from alembic import op

revision = "20261129_04"
down_revision = "20261129_03"
branch_labels = None
depends_on = None


def _graph_tables_present() -> bool:
    # The runtime graph bootstrap creates graph_snapshots (with both columns) when the graph schema is first used; a
    # database that has not reached that point has nothing for this revision to alter.
    return bool(op.get_bind().exec_driver_sql("SELECT to_regclass('public.graph_snapshots') IS NOT NULL").scalar())


def upgrade() -> None:
    if not _graph_tables_present():
        return
    op.execute("ALTER TABLE public.graph_snapshots ADD COLUMN IF NOT EXISTS stats_breakdown TEXT")
    op.execute("ALTER TABLE public.graph_snapshots ADD COLUMN IF NOT EXISTS inventory_summary TEXT")
    op.execute("""
        UPDATE control_plane_schema_versions SET version=14,updated_at=now()
        WHERE component='graph' AND version=13
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE IF EXISTS public.graph_snapshots DROP COLUMN IF EXISTS inventory_summary")
    op.execute("ALTER TABLE IF EXISTS public.graph_snapshots DROP COLUMN IF EXISTS stats_breakdown")
    op.execute("UPDATE control_plane_schema_versions SET version=13,updated_at=now() WHERE component='graph' AND version=14")
