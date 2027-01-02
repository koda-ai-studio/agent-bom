"""Bounded scoring inputs stored alongside a scan's versioned finding digest.

Only the overview trend uses this projection. The finding fold checks its own
freshness inputs, and inventory-dependent replay always loads complete jobs.
"""

from __future__ import annotations

from typing import Any

from pydantic import StrictBool
from pydantic_core import to_json

from agent_bom.api.finding_fold_jobs import FOLD_RESULT_KEYS, row_schema
from agent_bom.api.finding_row_inputs import history_ledger_reads_enabled
from agent_bom.api.finding_walk_cache import reuse_enabled
from agent_bom.api.models import JobStatus, ScanJob
from agent_bom.evidence.cloud_posture import BENCHMARK_FIELDS

_SCORE_FIELDS = FOLD_RESULT_KEYS.union(
    {
        "posture_scorecard",
        "summary",
        "finding_summary",
        "scan_performance",
        "scan_performance_data",
        "coverage_warnings",
        "possibly_affected",
        "cloud_inventory",
        "cloud_inventory_data",
    },
    (field for pair in BENCHMARK_FIELDS for field in pair),
)
_MAX_SCORE_BYTES = 96 * 1024


class TrendJob(ScanJob):
    """Private projection. Ordinary ScanJob readers ignore the extra metadata."""

    trend_v1: dict[str, Any]
    has_non_cloud: StrictBool


def has_non_cloud_evidence(result: dict[str, Any]) -> bool:
    """Same inventory test as the scan scorecard."""
    return bool(result.get("blast_radius")) or any(
        isinstance(agent, dict) and agent.get("mcp_servers") for agent in result.get("agents") or []
    )


def trend_metadata(slim: ScanJob, job: ScanJob) -> str:
    """Never store copies of package inventories, agent bodies or unbounded evidence."""
    result = job.result or {}
    score = {key: value for key, value in result.items() if key in _SCORE_FIELDS}
    if not score or len(to_json(score)) > _MAX_SCORE_BYTES:
        return slim.model_dump_json()
    return to_json({**slim.model_dump(mode="json"), "trend_v1": score, "has_non_cloud": has_non_cloud_evidence(result)}).decode()


def stored_trend_jobs(store: Any, tenant_id: str, listed: dict[str, str]) -> dict[str, ScanJob]:
    """Legacy, malformed and superseded projections are misses, never empty scores."""
    read = getattr(store, "finding_digests", None)
    if not callable(read) or not listed or not reuse_enabled() or history_ledger_reads_enabled():
        return {}
    schema = row_schema()
    jobs: dict[str, ScanJob] = {}
    for row in read(tenant_id, list(listed), metadata_only=True):
        job_id = row["job_id"]
        if job_id not in listed or listed[job_id] != row["job_version"] or schema != row["row_schema"]:
            continue
        try:
            job = TrendJob.model_validate_json(row["slim_job"])
        except (TypeError, ValueError):
            continue
        if job.job_id != job_id or job.tenant_id != tenant_id or job.status != JobStatus.DONE or not job.trend_v1:
            continue
        job.result = job.trend_v1
        jobs[job_id] = job
    return jobs
