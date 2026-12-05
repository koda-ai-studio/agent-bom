"""Read and write stored findings digests, and SQLite job row versions.

Every query names the tenant and reads by the ``(tenant_id, job_id)`` primary
key. Digest reads fetch :data:`READ_BATCH` jobs per round trip, so one read
never holds more than a batch of packed digests on top of what the caller keeps.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from agent_bom.api.storage.jobs import parse_job_payload
from agent_bom.core.tenancy import require_explicit_tenant_id

READ_BATCH = 16
_COLUMNS = "job_id, job_version, row_schema, inputs, horizon, row_count, history_rows, slim_job, packed_rows"
_SEPARATOR = "\x1f"


def digest_row(row: Any) -> dict[str, Any]:
    keys = ("job_id", "job_version", "row_schema", "inputs", "horizon", "row_count", "history_rows", "slim_job", "packed_rows")
    digest = dict(zip(keys, row, strict=True))
    digest["packed_rows"] = bytes(digest["packed_rows"])
    return digest


def batches(job_ids: list[str]) -> Iterator[list[str]]:
    for start in range(0, len(job_ids), READ_BATCH):
        yield job_ids[start : start + READ_BATCH]


def digest_values(tenant: str, digest: dict[str, Any]) -> tuple[Any, ...]:
    return (
        tenant,
        str(digest["job_id"]),
        str(digest["job_version"]),
        str(digest["row_schema"]),
        str(digest["inputs"]),
        digest.get("horizon"),
        int(digest["row_count"]),
        int(digest["history_rows"]),
        str(digest["slim_job"]),
        bytes(digest["packed_rows"]),
    )


UPSERT = (
    f"INSERT INTO scan_finding_digests (tenant_id, {_COLUMNS}) VALUES ({{marks}}) "  # nosec B608 - fixed identifiers
    "ON CONFLICT (tenant_id, job_id) DO UPDATE SET job_version=excluded.job_version, row_schema=excluded.row_schema, "
    "inputs=excluded.inputs, horizon=excluded.horizon, row_count=excluded.row_count, history_rows=excluded.history_rows, "
    "slim_job=excluded.slim_job, packed_rows=excluded.packed_rows"
)


# SQLite ------------------------------------------------------------------------------------------------------------


def _sqlite_identity(self: Any) -> str:
    row = self._conn.execute("SELECT identity FROM job_overview_identity WHERE singleton=1").fetchone()
    return str(row[0]) if row else ""


def _sqlite_version(identity: str, tenant: str, job_id: str, version: Any) -> str:
    return _SEPARATOR.join((identity, tenant, job_id, str(version or 0)))


def sqlite_done_versions(self: Any, tenant_id: str) -> list[tuple[str, str]]:
    """``(job_id, row version)`` of every completed job, newest first, without reading a payload."""
    tenant = require_explicit_tenant_id(tenant_id)
    try:
        identity = _sqlite_identity(self)
        rows = self._conn.execute(
            "SELECT j.job_id, v.version FROM jobs j LEFT JOIN job_row_versions v ON v.tenant_id = j.tenant_id AND v.job_id = j.job_id "
            "WHERE j.tenant_id = ? AND j.status = 'done' ORDER BY j.created_at DESC",
            (tenant,),
        ).fetchall()
        return [(str(job_id), _sqlite_version(identity, tenant, str(job_id), version)) for job_id, version in rows]
    finally:
        self._shrink_connection_memory()
        self._close_thread_connection()


def sqlite_versioned_jobs(self: Any, tenant_id: str, job_ids: list[str]) -> list[tuple[str, Any]]:
    """``(version, job)`` for the named jobs as committed now, any status; a deleted job is absent."""
    tenant = require_explicit_tenant_id(tenant_id)
    if not job_ids:
        return []
    try:
        identity = _sqlite_identity(self)
        out: list[tuple[str, Any]] = []
        for batch in batches(list(job_ids)):
            marks = ",".join("?" for _ in batch)
            rows = self._conn.execute(
                "SELECT j.job_id, v.version, j.data FROM jobs j LEFT JOIN job_row_versions v "  # nosec B608 - placeholders only
                f"ON v.tenant_id = j.tenant_id AND v.job_id = j.job_id WHERE j.tenant_id = ? AND j.job_id IN ({marks})",
                (tenant, *batch),
            ).fetchall()
            out.extend((_sqlite_version(identity, tenant, str(job_id), version), parse_job_payload(data)) for job_id, version, data in rows)
        return out
    finally:
        self._shrink_connection_memory()
        self._close_thread_connection()


def sqlite_put_finding_digest(self: Any, tenant_id: str, digest: dict[str, Any]) -> None:
    tenant = require_explicit_tenant_id(tenant_id)
    try:
        self._conn.execute(UPSERT.format(marks=",".join("?" * 10)), digest_values(tenant, digest))
        self._conn.commit()
    finally:
        self._shrink_connection_memory()
        self._close_thread_connection()


def sqlite_finding_digests(self: Any, tenant_id: str, job_ids: list[str]) -> Iterator[dict[str, Any]]:
    """Stored digests for ``job_ids``, a batch at a time; jobs without one are absent."""
    tenant = require_explicit_tenant_id(tenant_id)
    try:
        for batch in batches(list(job_ids)):
            marks = ",".join("?" for _ in batch)
            rows = self._conn.execute(
                f"SELECT {_COLUMNS} FROM scan_finding_digests WHERE tenant_id = ? AND job_id IN ({marks})",  # nosec B608
                (tenant, *batch),
            ).fetchall()
            yield from (digest_row(row) for row in rows)
    finally:
        self._shrink_connection_memory()
        self._close_thread_connection()


def sqlite_write_with_job(self: Any, job: Any, digest: dict[str, Any]) -> None:
    """The job row and its digest in one transaction; the digest carries the version this write gave the row."""
    tenant = require_explicit_tenant_id(job.tenant_id)
    try:
        self._conn.execute("BEGIN IMMEDIATE")
        self._put_on_connection(job)
        row = self._conn.execute("SELECT version FROM job_row_versions WHERE tenant_id = ? AND job_id = ?", (tenant, job.job_id)).fetchone()
        version = _sqlite_version(_sqlite_identity(self), tenant, job.job_id, row[0] if row else None)
        self._conn.execute(
            UPSERT.format(marks=",".join("?" * 10)), digest_values(tenant, {**digest, "job_id": job.job_id, "job_version": version})
        )
        self._conn.commit()
    except BaseException:
        self._conn.rollback()
        raise
    finally:
        self._shrink_connection_memory()
        self._close_thread_connection()


__all__ = [
    "READ_BATCH",
    "sqlite_done_versions",
    "sqlite_finding_digests",
    "sqlite_put_finding_digest",
    "sqlite_versioned_jobs",
    "sqlite_write_with_job",
]
