"""Store each completed scan's findings digest beside its job row.

The ingest writes a scan's slim job and packed projected finding rows once
the job row commits, so the first findings read after an ingest, or in a new
process, loads them instead of decoding the whole report. A trigger on
``scan_jobs`` deletes a scan's digest on any write to or delete of its row,
so digests never outlive or misdescribe their job. Empty table only: scans
ingested before this revision are decoded as before.

Revision ID: 20261205_01
Revises: 20261129_04
"""

from alembic import op

from agent_bom.api.storage.finding_digest_schema import POSTGRES_FINDING_DIGESTS_V1, POSTGRES_FINDING_DIGESTS_V1_DOWNGRADE

revision = "20261205_01"
down_revision = "20261129_04"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(POSTGRES_FINDING_DIGESTS_V1)


def downgrade() -> None:
    # Derived data only: readers decode reports without it.
    op.execute(POSTGRES_FINDING_DIGESTS_V1_DOWNGRADE)
