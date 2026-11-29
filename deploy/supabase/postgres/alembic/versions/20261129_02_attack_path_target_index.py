"""Index stored attack paths by target so impact depth is a seek, not a snapshot scan.

An impact read without an explicit depth walks at least as far as the longest
stored path ending at the node: ``MAX(hop_count)`` over ``graph_attack_paths``
filtered by ``target_node``. No index led by the target, so every impact read
scanned every stored path of the snapshot.

Revision ID: 20261129_02
Revises: 20261129_01
"""

from __future__ import annotations

from alembic import op

revision = "20261129_02"
down_revision = "20261129_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_pg_graph_attack_paths_target "
            "ON public.graph_attack_paths (tenant_id, scan_id, target_node, hop_count)"
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS public.idx_pg_graph_attack_paths_target")
