"""Build a scan's findings digest and commit it with the scan, so readers load it instead of decoding the report.

The ingest builds the digest from the job exactly as a reader would decode it,
then writes the terminal job row and the digest in one transaction
(:func:`store_job_with_digest`): no reader sees the scan stored without its
digest. Best effort: when the digest cannot be built the job is stored alone
and the next reader decodes the report, as before.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from agent_bom.api.finding_fold_jobs import _pack, _slim, row_schema
from agent_bom.api.finding_read_context import finding_read_scope
from agent_bom.api.finding_row_inputs import history_ledger_reads_enabled, scan_row_inputs
from agent_bom.api.finding_walk_cache import reuse_enabled
from agent_bom.api.job_payload_codec import encode_job_payload
from agent_bom.api.models import JobStatus, ScanJob
from agent_bom.api.scan_finding_projection import _iter_scan_findings, scan_row_sources
from agent_bom.api.storage.jobs import parse_job_payload
from agent_bom.api.trend_inputs import trend_metadata

_logger = logging.getLogger(__name__)


def build_finding_digest(job: ScanJob, *, committed: bool = False) -> dict[str, Any] | None:
    """``job``'s digest without its row version; ``None`` when there is none to keep or building it failed."""
    if job.status != JobStatus.DONE or not job.result or not reuse_enabled() or history_ledger_reads_enabled():
        return None
    try:
        with finding_read_scope():
            decoded = job if committed else parse_job_payload(encode_job_payload(job))
            fingerprint, horizon = scan_row_inputs(job.tenant_id, sources=scan_row_sources(job.tenant_id), window_job_ids=())
            rows = _iter_scan_findings(decoded)
        packed = _pack(rows)
        if packed is None:
            return None
        slim, history = _slim(decoded)
        metadata = trend_metadata(slim, decoded)
    except Exception as exc:  # noqa: BLE001 - derived data; readers decode the report without it
        _logger.warning("findings digest not built: %s", type(exc).__name__)
        return None
    return {
        "job_id": job.job_id,
        "row_schema": row_schema(),
        "inputs": json.dumps(list(fingerprint)),
        "horizon": horizon,
        "row_count": len(rows),
        "history_rows": history,
        "slim_job": metadata,
        "packed_rows": packed,
    }


def store_job_with_digest(store: Any, job: ScanJob) -> bool:
    """Store ``job``, with its findings digest in the same transaction when the store keeps digests; True if it did."""
    writer = getattr(store, "put_with_finding_digest", None)
    digest = build_finding_digest(job) if callable(writer) else None
    if digest is None or not callable(writer):
        store.put(job)
        return False
    writer(job, digest)
    return True


def persist_finding_digest(store: Any, tenant_id: str, job_id: str) -> bool:
    """Write the digest of an already committed job at its current row version; ``False`` when there is none to keep."""
    put = getattr(store, "put_finding_digest", None)
    load = getattr(store, "jobs_with_versions", None)
    if not callable(put) or not callable(load):
        return False
    loaded = [(version, job) for version, job in load(tenant_id, [job_id]) if job.job_id == job_id]
    digest = build_finding_digest(loaded[0][1], committed=True) if loaded else None
    if digest is None:
        return False
    put(tenant_id, {**digest, "job_version": loaded[0][0]})
    return True


__all__ = ["build_finding_digest", "persist_finding_digest", "store_job_with_digest"]
