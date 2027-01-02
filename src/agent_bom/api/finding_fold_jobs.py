"""Decode and project each committed scan once per row version for the findings fold.

Rebuilding the current findings after any job write decoded every retained
report and projected all of its findings again, so one new scan cost as much as
all retained history and every reader waited for it. A job store that reports a
version per committed row (:meth:`PostgresJobStore.done_job_versions`) lets the
fold decode only rows it has not seen at that version.

Each digest keeps the job with its result trimmed to :data:`FOLD_RESULT_KEYS`
(what job selection and retained history read) and the job's projected rows.
Projected rows also read tenant-wide inputs; a digest serves only the row-input
fingerprint it was built under and only before that fingerprint's clock
horizon.

Projected rows are held as zstd-compressed JSON, not as live objects. Held live,
a few dozen retained scans came to millions of dicts and lists: gigabytes of
resident memory that every full garbage collection walked, freezing every
request for seconds while a scan landed. Each fold decodes the rows it reads, so
callers get rows of their own and nothing they do reaches the digest.

The ingest also stores each scan's digest (see
:mod:`agent_bom.api.finding_digest_persist`), so a process that has not built
one loads the stored slim job and packed rows instead of decoding the report.
A stored digest serves only the job row version, row schema and row-input
fingerprint it was built under; anything else decodes as before, and the first
such decode in a process is logged.

Stores without row versions, and the opt-in snapshot read modes (which read
other stores per job), keep the full decode. ``AGENT_BOM_FINDING_WALK_CACHE=0``
turns this off with the rest of the cross-request finding reuse.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

import zstandard as zstd
from pydantic_core import from_json

from agent_bom import __version__
from agent_bom.api.finding_read_context import cached_read
from agent_bom.api.finding_row_inputs import history_ledger_reads_enabled
from agent_bom.api.finding_walk_cache import reuse_enabled
from agent_bom.api.models import JobStatus, ScanJob

#: Result keys the fold reads besides the projected rows: selection, scope, coverage and retained history.
FOLD_RESULT_KEYS = frozenset(
    {
        "dry_run",
        "findings",
        "generated_at",
        "no_scan",
        "pushed",
        "scan_id",
        "scan_run",
        "scan_scope",
        "scan_skipped",
        "scan_sources",
        "scan_timestamp",
        "source_scope",
        "target_scope",
    }
)
#: Row fields retained history reads: the occurrence key and the dates and deadline it carries forward.
HISTORY_ROW_KEYS = frozenset(
    {
        "report_canonical_id",
        "canonical_id",
        "environment",
        "first_seen",
        "sla_due_at",
        "sla_due_at_source",
        "kev_due_date",
        "effective_severity",
        "severity",
    }
)
#: Upper bound on retained-history plus projected rows held across all digests in a process.
MAX_DIGEST_ROWS = 400_000
# Inventory-only scans still hold models and metadata even with no rows.
MAX_DIGEST_JOBS = 2048
#: Bump when projected rows change shape; a stored digest from another schema or release is rebuilt.
DIGEST_ROW_SCHEMA = 1

_logger = logging.getLogger(__name__)
_fallback_logged = threading.Event()


def row_schema() -> str:
    return f"{DIGEST_ROW_SCHEMA}:{__version__}"


@dataclass
class _Digest:
    """A completed scan as the fold reads it; rows are projected only once the fold selects the scan."""

    job: ScanJob
    size: int
    packed: bytes | None = None
    row_count: int = 0
    inputs: tuple[Any, ...] | None = None
    horizon: float | None = None


_LOCK = threading.Lock()
_DIGESTS: OrderedDict[tuple[str, str, str], _Digest] = OrderedDict()
_held = 0
Projection = Callable[[ScanJob], list[dict[str, Any]]]


def clear() -> None:
    global _held
    with _LOCK:
        _DIGESTS.clear()
        _held = 0


def _rows_fresh(digest: _Digest, inputs: tuple[Any, ...]) -> bool:
    return digest.packed is not None and digest.inputs == inputs and (digest.horizon is None or time.time() < digest.horizon)


def _pack(rows: list[dict[str, Any]]) -> bytes | None:
    """``None`` when a row holds a value JSON would not round-trip; those rows are re-projected instead."""
    try:
        raw = json.dumps(rows, separators=(",", ":"), allow_nan=True).encode()
    except (TypeError, ValueError):
        return None
    return zstd.ZstdCompressor(level=3).compress(raw)


def _unpack(packed: bytes) -> list[dict[str, Any]]:
    raw = zstd.ZstdDecompressor().decompress(packed)
    try:
        return list(from_json(raw, cache_strings=True))
    except ValueError:
        # Lone surrogates and deep nesting the fast parser refuses; the stdlib wrote them.
        return list(json.loads(raw))


def _resize(version: str, digest: _Digest, size: int) -> None:
    """Account ``digest`` at ``size`` rows and evict the least recently used past the bound."""
    global _held
    with _LOCK:
        key = (digest.job.tenant_id, digest.job.job_id, version)
        previous = _DIGESTS.pop(key, None)
        if previous is not None:
            _held -= previous.size
        if size > MAX_DIGEST_ROWS:
            return
        digest.size = size
        _DIGESTS[key] = digest
        _held += size
        while _held > MAX_DIGEST_ROWS or len(_DIGESTS) > MAX_DIGEST_JOBS:
            _, evicted = _DIGESTS.popitem(last=False)
            _held -= evicted.size


def _stored(
    tenant_id: str, store: Any, listed: dict[str, str], wanted: list[str], fingerprint: tuple[Any, ...]
) -> dict[str, tuple[str, _Digest]]:
    """Digests the ingest stored for ``wanted`` at their listed row version; rows only under ``fingerprint``."""
    read = getattr(store, "finding_digests", None)
    if not callable(read) or not wanted:
        return {}
    found: dict[str, tuple[str, _Digest]] = {}
    schema = row_schema()
    for row in read(tenant_id, wanted):
        job_id = str(row["job_id"])
        version = listed.get(job_id)
        if version is None or row["job_version"] != version or row["row_schema"] != schema:
            continue
        try:
            slim = ScanJob.model_validate_json(row["slim_job"])
        except (ValueError, TypeError):
            continue
        if slim.job_id != job_id or slim.tenant_id != tenant_id:
            continue
        if slim.status != JobStatus.DONE or not slim.result:
            continue
        history = int(row["history_rows"])
        digest = _Digest(slim, history)
        if tuple(json.loads(row["inputs"])) == fingerprint:
            digest.packed, digest.row_count = row["packed_rows"], int(row["row_count"])
            digest.inputs, digest.horizon = fingerprint, row["horizon"]
        found[job_id] = (version, digest)
    return found


def _note_fallback(count: int) -> None:
    if _fallback_logged.is_set():
        return
    _fallback_logged.set()
    _logger.info("findings digest not stored for %d scan(s); decoding the full report (logged once per process)", count)


def _history_row(row: Any) -> Any:
    """Only what retained history reads: identity, environment, first sighting, deadline and KEV date."""
    if not isinstance(row, dict):
        return row
    kept = {key: row[key] for key in HISTORY_ROW_KEYS if key in row}
    asset, evidence = row.get("asset"), row.get("evidence")
    if isinstance(asset, dict) and "environment" in asset:
        kept["asset"] = {"environment": asset["environment"]}
    if isinstance(evidence, dict) and "kev_due_date" in evidence:
        kept["evidence"] = {"kev_due_date": evidence["kev_due_date"]}
    return kept


def _slim(job: ScanJob) -> tuple[ScanJob, int]:
    result = job.result or {}
    kept = {key: result[key] for key in FOLD_RESULT_KEYS if key in result}
    findings = kept.get("findings")
    if isinstance(findings, list):
        kept["findings"] = [_history_row(row) for row in findings]
    return job.model_copy(update={"result": kept}), len(findings) if isinstance(findings, list) else 0


def fold_jobs(
    tenant_id: str, store: Any, inputs: tuple[tuple[Any, ...], float | None], project: Projection
) -> tuple[list[ScanJob], Projection] | None:
    """Completed jobs for the fold, newest first, and their projected rows; ``None`` to decode in full.

    Every completed scan is decoded once per row version into a slim digest. Rows
    are projected only for the scans the fold asks for (the current snapshot per
    scope), reusing a job decoded in this call or reloading just that one.
    """
    list_versions = getattr(store, "done_job_versions", None)
    load = getattr(store, "jobs_with_versions", None)
    if not callable(list_versions) or not callable(load) or not reuse_enabled() or history_ledger_reads_enabled():
        return None
    fingerprint, horizon = inputs
    # Reuse only the listing inside one revision-checked trend attempt.
    # The surrounding before/after checks always query the store directly.
    snapshot = cached_read(("trend_versions", tenant_id))
    versions = snapshot[1] if snapshot is not None and snapshot[0] is store else list_versions(tenant_id)
    held: dict[str, tuple[str, _Digest]] = {}
    with _LOCK:
        for job_id, version in versions:
            key = tenant_id, job_id, version
            if (digest := _DIGESTS.get(key)) is not None:
                _DIGESTS.move_to_end(key)
                held[job_id] = (version, digest)
    decoded: dict[str, ScanJob] = {}

    def keep(version: str, job: ScanJob) -> None:
        if job.tenant_id != tenant_id or job.status != JobStatus.DONE or not job.result:
            return
        slim, history = _slim(job)
        digest = _Digest(slim, history)
        decoded[job.job_id] = job
        held[job.job_id] = (version, digest)
        _resize(version, digest, history)

    missing = [job_id for job_id, _ in versions if job_id not in held]
    for job_id, (version, digest) in _stored(tenant_id, store, dict(versions), missing, fingerprint).items():
        held[job_id] = (version, digest)
        _resize(version, digest, digest.size + digest.row_count)
    missing = [job_id for job_id in missing if job_id not in held]
    if missing and callable(getattr(store, "finding_digests", None)):
        _note_fallback(len(missing))
    for version, job in load(tenant_id, missing) if missing else ():
        keep(version, job)
    ordered = [held[job_id] for job_id, _ in versions if job_id in held]
    by_slim = {id(digest.job): (version, digest) for version, digest in ordered}

    def rows_for(slim: ScanJob) -> list[dict[str, Any]]:
        version, digest = by_slim[id(slim)]
        if _rows_fresh(digest, fingerprint) and digest.packed is not None:
            blob = digest.packed
            # Trend composition folds the same rows for posture and issue
            # counts. Only share immutable inputs within this revision attempt.
            memo: dict[tuple[str, bytes], list[dict[str, Any]]] | None = cached_read(("trend_rows", tenant_id))
            if memo is None:
                return _unpack(blob)
            key = (version, blob)
            if key not in memo:
                memo[key] = _unpack(blob)
            return memo[key]
        full = decoded.get(slim.job_id)
        if full is None:
            reloaded = [job for _, job in load(tenant_id, [slim.job_id]) if job.job_id == slim.job_id and job.tenant_id == tenant_id]
            if not reloaded:  # deleted since it was listed
                return []
            full = reloaded[0]
        history = digest.size - digest.row_count
        rows = project(full)
        packed = _pack(rows)
        # Do not change a digest another reader is using under a different fingerprint.
        digest = replace(digest, packed=packed, row_count=len(rows) if packed is not None else 0)
        digest.inputs, digest.horizon = (fingerprint, horizon) if packed is not None else (None, None)
        by_slim[id(slim)] = version, digest
        _resize(version, digest, history + digest.row_count)
        return rows

    return [digest.job for _, digest in ordered], rows_for


__all__ = ["DIGEST_ROW_SCHEMA", "FOLD_RESULT_KEYS", "MAX_DIGEST_ROWS", "clear", "fold_jobs", "row_schema"]
