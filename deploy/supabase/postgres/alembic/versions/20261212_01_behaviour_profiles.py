"""Persist tenant and issuer scoped managed-agent request evidence."""

from alembic import op

from agent_bom.api.storage.behaviour_profile_schema import POSTGRES_BEHAVIOUR_PROFILES_V1

revision = "20261212_01"
down_revision = "20261205_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for statement in POSTGRES_BEHAVIOUR_PROFILES_V1:
        op.execute(statement)


def downgrade() -> None:
    # Retain historical runtime evidence when rolling back application code.
    pass
