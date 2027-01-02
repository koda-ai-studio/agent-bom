"""Postgres reads and writes of stored findings digests, under the tenant's RLS binding."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from agent_bom.api import job_status_count_cache
from agent_bom.api.postgres_common import _tenant_connection
from agent_bom.api.storage.finding_digests import UPSERT, batches, digest_columns, digest_row, digest_values
from agent_bom.api.storage.job_payload_cache import _VERSION
from agent_bom.core.tenancy import require_explicit_tenant_id

_COLUMNS = "job_id, job_version, row_schema, inputs, horizon, row_count, history_rows, slim_job, packed_rows"
_MARKS = ",".join(["%s"] * 10)


def postgres_put_finding_digest(self: Any, tenant_id: str, digest: dict[str, Any]) -> None:
    tenant = require_explicit_tenant_id(tenant_id)
    with self._scope_connection() as conn:
        conn.execute(UPSERT.format(marks=_MARKS), digest_values(tenant, digest))
        conn.commit()


def postgres_put_with_finding_digest(self: Any, job: Any, digest: dict[str, Any]) -> None:
    """Commit ``job`` and its findings digest together, so no reader sees the job without it."""
    tenant = require_explicit_tenant_id(job.tenant_id)
    with _tenant_connection(self._pool) as conn:
        self._put_on_connection(conn, job)
        row = conn.execute(f"SELECT {_VERSION} FROM scan_jobs WHERE team_id = %s AND job_id = %s", (tenant, job.job_id)).fetchone()  # nosec B608
        if row is not None:
            conn.execute(UPSERT.format(marks=_MARKS), digest_values(tenant, {**digest, "job_id": job.job_id, "job_version": str(row[0])}))
        conn.commit()
    job_status_count_cache.invalidate_tenant(job.tenant_id)


def postgres_finding_digests(self: Any, tenant_id: str, job_ids: list[str], *, metadata_only: bool = False) -> Iterator[dict[str, Any]]:
    """Stored digests for ``job_ids``, a batch at a time; jobs without one are absent."""
    tenant = require_explicit_tenant_id(tenant_id)
    for batch in batches(list(job_ids)):
        with self._scope_connection() as conn:
            rows = conn.execute(
                f"SELECT {digest_columns(metadata_only)} FROM scan_finding_digests WHERE tenant_id = %s AND job_id = ANY(%s::text[])",  # nosec B608
                (tenant, batch),
            ).fetchall()
        yield from (digest_row(row, metadata_only=metadata_only) for row in rows)


class PostgresFindingDigests:
    """Stored findings digest methods of the Postgres job store; the schema ships with the job store's own DDL."""

    put_finding_digest = postgres_put_finding_digest
    finding_digests = postgres_finding_digests
    put_with_finding_digest = postgres_put_with_finding_digest


__all__ = ["PostgresFindingDigests", "postgres_finding_digests", "postgres_put_finding_digest", "postgres_put_with_finding_digest"]
