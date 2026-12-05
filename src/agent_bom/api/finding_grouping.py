"""Finding grouping."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException

from agent_bom.api import finding_cursor
from agent_bom.api.finding_group_key import _finding_group_identity as _finding_group_identity
from agent_bom.api.finding_group_lifecycle import group_lifecycle_fields, new_group_lifecycle, record_group_occurrence
from agent_bom.api.finding_list_envelope import finding_list_envelope
from agent_bom.api.finding_list_helpers import _FINDING_GROUP_MAX_OCCURRENCES, _FINDING_GROUP_OCCURRENCE_SAMPLE, _normalize_facet_severity
from agent_bom.api.finding_scope_filters import _finding_identity as _finding_identity
from agent_bom.api.finding_view_filters import _copy_first_page_metadata as _copy_first_page_metadata
from agent_bom.api.hub_reference_payload import payload_is_kev
from agent_bom.core.reachability import reachability_bucket
from agent_bom.core.severity import severity_rank
from agent_bom.evidence.finding_lanes import finding_lane, lane_counts

__all__ = ["_finding_identity", "attach_lane_counts", "cloud_control_severity_counts", "lane_severity_counts", "select_group_lane"]


def _finding_group_offset(cursor: str | None, offset: int, sort_key: str) -> int:
    if not cursor:
        return offset
    try:
        group_offset = finding_cursor.decode_finding_group_cursor(cursor, expected_sort=sort_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid grouped findings cursor") from exc
    if group_offset is None:
        raise HTTPException(status_code=400, detail="Cursor is not valid for grouped findings")
    return group_offset


def _collect_group_occurrences(
    fetch_page: Callable[[int, str | None, bool], dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[str], str | None]:
    """Read the hard-bounded occurrence window in keyset-backed batches.

    Grouping already materializes at most 50k occurrences; small internal
    pages made the scan spine deserialize and enrich again for every page.
    """
    rows: list[dict[str, Any]] = []
    source_cursor: str | None = None
    first_page: dict[str, Any] | None = None
    warnings: list[str] = []
    while len(rows) < _FINDING_GROUP_MAX_OCCURRENCES:
        page = fetch_page(_FINDING_GROUP_MAX_OCCURRENCES - len(rows), source_cursor, first_page is None)
        if first_page is None:
            first_page = page
        page_rows = page.get("findings")
        if isinstance(page_rows, list):
            rows.extend(row for row in page_rows if isinstance(row, dict))
        warnings.extend(str(item) for item in page.get("warnings", []) if str(item))
        source_cursor = str(page.get("next_cursor") or "") or None
        if not source_cursor:
            break
    return rows, first_page, warnings, source_cursor


_PACKAGE_VERSION_SAMPLE = 20


def _occurrence_package_version(row: dict[str, Any]) -> str:
    version = str(row.get("package_version") or "").strip()
    if version:
        return version
    label = str(row.get("package") or "").strip()
    at = label.rfind("@")
    return label[at + 1 :].strip() if at > 0 else ""


def _record_package_version(group: dict[str, Any], row: dict[str, Any]) -> None:
    """Distinct versions across every occurrence, so a row never shows one version with another's scope."""
    version = _occurrence_package_version(row)
    seen = group["_package_version_set"]
    if not version or version in seen:
        return
    seen.add(version)
    if len(group["package_versions"]) < _PACKAGE_VERSION_SAMPLE:
        group["package_versions"].append(version)


def _group_occurrence_rows(rows: list[dict[str, Any]], *, cloud_controls: bool = False) -> list[dict[str, Any]]:
    """Fold occurrences onto their canonical issue identity with a bounded sample."""
    grouped: dict[str, dict[str, Any]] = {}
    for row in rows:
        group_id, group_key = _finding_group_identity(row, cloud_controls=cloud_controls)
        group = grouped.get(group_id)
        if group is None:
            group = dict(row)
            group.update(
                finding_group_id=group_id,
                finding_group_key=group_key,
                occurrence_count=0,
                unreconfirmed_occurrence_count=0,
                _lifecycle=new_group_lifecycle(),
                _occurrence_rows=[],
                _reach_rank=0,
                _has_epss=False,
                occurrences_truncated=False,
                package_versions=[],
                _package_version_set=set(),
            )
            grouped[group_id] = group
        any_kev = payload_is_kev(row) or payload_is_kev(group)
        if severity_rank(str(row.get("severity") or "unknown")) > severity_rank(str(group.get("severity") or "unknown")):
            # An issue is as severe as its worst open occurrence. Taking the
            # first row instead made the issue histogram depend on list sort.
            aggregate = {
                key: group[key]
                for key in (
                    "finding_group_id",
                    "finding_group_key",
                    "occurrence_count",
                    "unreconfirmed_occurrence_count",
                    "_lifecycle",
                    "_occurrence_rows",
                    "_reach_rank",
                    "_has_epss",
                    "occurrences_truncated",
                    "package_versions",
                    "_package_version_set",
                )
            }
            group.clear()
            group.update(row)
            group.update(aggregate)
        if any_kev:
            group["is_kev"] = True
        # Issue-level signals see every occurrence, not only the bounded sample.
        group["_reach_rank"] = max(int(group["_reach_rank"]), _REACH_RANK[reachability_bucket(row)])
        group["_has_epss"] = bool(group["_has_epss"]) or _has_epss(row)
        group["occurrence_count"] = int(group["occurrence_count"]) + 1
        record_group_occurrence(group["_lifecycle"], row)
        _record_package_version(group, row)
        # The representative may be an image occurrence with no agent; the issue
        # still affects every agent and server its other occurrences name.
        for scope_key in ("affected_agents", "affected_servers"):
            merged = [str(value) for value in (group.get(scope_key) or []) if value]
            merged.extend(str(value) for value in (row.get(scope_key) or []) if value and str(value) not in merged)
            group[scope_key] = merged
        if row.get("observation_status") == "unreconfirmed":
            group["unreconfirmed_occurrence_count"] = int(group["unreconfirmed_occurrence_count"]) + 1
        occurrences = group["_occurrence_rows"]
        if isinstance(occurrences, list) and len(occurrences) < _FINDING_GROUP_OCCURRENCE_SAMPLE:
            occurrences.append(row)
        else:
            group["occurrences_truncated"] = True
    for group in grouped.values():
        group.update(group_lifecycle_fields(group["_lifecycle"]))
    return list(grouped.values())


_REACH_RANK = {"unassessed": 0, "unreachable": 1, "reachable": 2}
_REACH_BUCKETS = {rank: bucket for bucket, rank in _REACH_RANK.items()}


def _has_epss(row: dict[str, Any]) -> bool:
    epss = row.get("epss_score")
    return isinstance(epss, (int, float)) and not isinstance(epss, bool)


def attach_signal_facets(envelope: dict[str, Any], groups: list[dict[str, Any]]) -> None:
    """Count reachability and exploit intelligence per issue group, like the severity facet.

    ``groups`` is the lane- and severity-filtered set the page total counts, so
    each partition sums to the self-excluded severity band. An issue is
    reachable when any occurrence is; it is KEV when any occurrence is.
    """
    reachability = {"reachable": 0, "unreachable": 0, "unassessed": 0}
    exploit = {"kev_and_epss": 0, "kev_only": 0, "epss_only": 0, "unavailable": 0}
    for group in groups:
        reachability[_REACH_BUCKETS[int(group.get("_reach_rank") or 0)]] += 1
        kev, epss = payload_is_kev(group), bool(group.get("_has_epss"))
        exploit["kev_and_epss" if kev and epss else "kev_only" if kev else "epss_only" if epss else "unavailable"] += 1
    envelope.setdefault("facets", {}).update(reachability=reachability, exploit_intelligence=exploit)
    envelope.setdefault("facet_metadata", {})["signal_basis"] = "canonical issue groups"


def _grouped_severity_counts(groups: list[dict[str, Any]]) -> dict[str, int]:
    counts = {key: 0 for key in ("critical", "high", "medium", "low", "info", "unknown")}
    for group in groups:
        counts[_normalize_facet_severity(group.get("severity"))] += 1
    return counts


def _attach_grouping_metadata(
    envelope: dict[str, Any],
    *,
    first_page: dict[str, Any] | None,
    groups: list[dict[str, Any]],
    scanned: int,
    truncated: bool,
    severity_counts: dict[str, int] | None,
) -> None:
    envelope["grouping"] = {
        "status": "partial" if truncated else "complete",
        "scanned_occurrences": scanned,
        "scan_budget": _FINDING_GROUP_MAX_OCCURRENCES,
        "occurrence_total": sum(int(group.get("occurrence_count") or 0) for group in groups),
        "kev_issue_total": sum(1 for group in groups if payload_is_kev(group)),
        "occurrence_sample_limit": _FINDING_GROUP_OCCURRENCE_SAMPLE,
    }
    _copy_first_page_metadata(envelope, first_page, ("facets", "facets_approximate", "facet_metadata", "scope_completeness"))
    if severity_counts is not None:
        # Reachability and exploit facets partition the same issue groups the page total counts.
        attach_signal_facets(envelope, groups)
    if first_page and severity_counts is not None:
        envelope.setdefault("facets", {})["severity"] = severity_counts
        envelope.setdefault("facet_metadata", {})["severity_basis"] = "canonical issue groups"


def _groups_envelope(
    page_groups: list[dict[str, Any]],
    *,
    first_page: dict[str, Any] | None,
    total: int,
    limit: int,
    offset: int,
    sort: str,
    scan_id: str | None,
    cursor: str | None,
    next_cursor: str,
    warnings: list[str],
    severity: str | None,
    truncated: bool,
) -> dict[str, Any]:
    filters = dict(first_page.get("filters") or {}) if first_page else {}
    filters["group_occurrences"] = True
    if severity is not None:
        filters["severity"] = severity
    return finding_list_envelope(
        findings=page_groups,
        total=total,
        limit=limit,
        offset=offset,
        sort=sort,
        scan_id=scan_id,
        cursor=cursor or "",
        next_cursor=next_cursor,
        filters=filters,
        warnings=list(dict.fromkeys(warnings)),
        total_approximate=truncated,
        source="scan_and_current_ingest_finding_groups",
        scope="tenant current-state issue groups over asset-scoped occurrences",
    )


def select_group_lane(all_groups: list[dict[str, Any]], severity: str | None, lane: str | None) -> tuple[list, list, dict]:
    severity_groups = [g for g in all_groups if severity is None or _normalize_facet_severity(g.get("severity")) == severity]
    counts = lane_counts(severity_groups)
    selected = lane.strip().lower() if lane and lane.strip() else None

    def matches(group: dict[str, Any]) -> bool:
        return selected is None or finding_lane(group) == selected

    selected_groups = list(filter(matches, all_groups))
    if selected == "cloud":
        # Control grouping is a lane presentation, not a new canonical issue
        # identity. Overview and graph totals retain their occurrence contract.
        selected_groups = _group_occurrence_rows(
            [row for group in selected_groups for row in group["_occurrence_rows"]], cloud_controls=True
        )
        filtered = _group_occurrence_rows(
            [row for group in filter(matches, severity_groups) for row in group["_occurrence_rows"]], cloud_controls=True
        )
        return filtered, selected_groups, counts
    filtered = [g for g in selected_groups if severity is None or _normalize_facet_severity(g.get("severity")) == severity]
    return filtered, selected_groups, counts


def attach_lane_counts(envelope: dict, lane: str | None, counts: dict, partial: bool, include: bool) -> None:
    if lane and lane.strip():
        envelope["filters"]["lane"] = lane.strip().lower()
    if lane and lane.strip().lower() == "cloud":
        envelope["count_metadata"]["definition"] = "Cloud control groups matching the tenant, window, and filters."
        envelope["count_metadata"]["scope"] = "tenant current-state cloud controls grouped by provider, result type, and benchmark version"
        envelope["grouping"]["unit"] = "control_groups"
        envelope["grouping"]["canonical_issue_total"] = counts.get("cloud", 0)
        if "facet_metadata" in envelope:
            envelope["facet_metadata"]["severity_basis"] = "cloud control groups"
    if include:
        envelope.setdefault("facets", {})["lane"] = counts
        envelope["lane_counts_approximate"] = partial


def cloud_control_severity_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    """Count control groups reachable through each self-excluding severity filter."""
    buckets: dict[str, set[str]] = {key: set() for key in ("critical", "high", "medium", "low", "info", "unknown")}
    for row in rows:
        if finding_lane(row) == "cloud":
            group_id, _ = _finding_group_identity(row, cloud_controls=True)
            buckets[_normalize_facet_severity(row.get("severity"))].add(group_id)
    return {key: len(values) for key, values in buckets.items()}


def lane_severity_counts(groups: list[dict[str, Any]], rows: list[dict[str, Any]], lane: str | None) -> dict[str, int]:
    if lane and lane.strip().lower() == "cloud":
        return cloud_control_severity_counts(rows)
    return _grouped_severity_counts(groups)
