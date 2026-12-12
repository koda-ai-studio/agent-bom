"""Evidence required before absence in a later report can imply resolution."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def report_scope_id(report: Mapping[str, Any]) -> str | None:
    """Use recorded target identity, never a redacted path or display name."""
    context = _mapping(_mapping(report.get("project_inventory")).get("repository_context"))
    scope = context.get("scope_id") or report.get("comparison_scope_id")
    return scope if isinstance(scope, str) and scope else None


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else None
    except ValueError:
        return None


def _coverage(report: Mapping[str, Any]) -> tuple[bool, tuple[str, ...]]:
    run = _mapping(report.get("scan_run"))
    scopes = run.get("scopes", [])
    issues = run.get("issues", [])
    if not isinstance(scopes, list) or not isinstance(issues, list):
        return False, ()
    requested = [row for row in scopes if not isinstance(row, Mapping) or row.get("requested", True)]
    complete = run.get("outcome") == "complete" and not report.get("coverage_warnings") and not report.get("truncated")
    complete = complete and all(isinstance(row, Mapping) and row.get("status") == "complete" for row in requested)
    complete = complete and all(
        isinstance(row, Mapping)
        and row.get("affects_coverage") is False
        and row.get("code") != "vulnerability_scan_skipped"
        and row.get("message") != "Vulnerability scanning skipped by request"
        for row in issues
    )
    performance = _mapping(report.get("scan_performance") or report.get("scan_performance_data"))
    complete = complete and performance.get("coverage_state") != "incomplete"
    names = tuple(sorted(str(row.get("name", "")) for row in requested if isinstance(row, Mapping)))
    return bool(complete), names


def comparison_basis(previous: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, str | None]:
    previous_complete, previous_scopes = _coverage(previous)
    current_complete, current_scopes = _coverage(current)
    previous_scope, current_scope = report_scope_id(previous), report_scope_id(current)
    previous_time, current_time = _time(previous.get("generated_at")), _time(current.get("generated_at"))
    reason = None
    if not previous_complete or not current_complete:
        reason = "incomplete_collection"
    elif not previous_scope or not current_scope:
        reason = "missing_scope_identity"
    elif previous_scope != current_scope or previous.get("tenant_id") != current.get("tenant_id"):
        reason = "different_scope"
    elif previous_scopes != current_scopes or previous.get("scan_sources") != current.get("scan_sources"):
        reason = "different_collection_coverage"
    elif previous_time is None or current_time is None or current_time <= previous_time:
        reason = "invalid_snapshot_order"
    return {"status": "unavailable" if reason else "comparable", "reason": reason}


def compact_comparison_metadata(report: Mapping[str, Any], *, scope_id: str | None = None) -> dict[str, Any]:
    """Retain bounded hashes and coverage status, without paths or issue messages."""
    import hashlib
    import json

    complete, scopes = _coverage(report)
    coverage_key = hashlib.sha256(json.dumps([scopes, report.get("scan_sources")], sort_keys=True).encode()).hexdigest()
    return {
        "comparison_scope_id": scope_id or report_scope_id(report),
        "scan_run": {"outcome": "complete" if complete else "partial"},
        "scan_sources": [coverage_key],
    }
