"""Crypto inventory page: every CBOM asset of the tenant's current scans, filtered, faceted and paginated.

Assets come from the ``crypto_bom`` blocks of the current scans (one per target
scope), newest first, bounded by ``MAX_ASSETS``. Reach is never inferred here:
an asset names the agents and MCP servers its finding was linked to at scan
time, looked up by scan and finding id in the same bounded current-finding stream
the Crypto lane lists. Facets are computed over the whole bounded set before
the class, family, agent and server filters, so clicking a facet row yields a
table total equal to the facet count.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import Request

from agent_bom.api import time_window
from agent_bom.api.finding_read_context import finding_read_snapshot
from agent_bom.api.finding_snapshot_read import current_findings_snapshot
from agent_bom.api.findings_current import current_scan_jobs
from agent_bom.api.scan_finding_read import _completed_jobs_for_tenant
from agent_bom.api.scan_request_context import _tenant_id
from agent_bom.cbom.classify import FINDING_CLASSES
from agent_bom.cbom.families import CRYPTO_FAMILIES, algorithm_family
from agent_bom.cbom.findings import crypto_finding_id
from agent_bom.cbom.models import CryptoAsset
from agent_bom.security import sanitize_text

MAX_ASSETS = 50_000
MAX_LINKED_FINDINGS = 50_000
TOP_REACH = 10
ASSET_CLASSES = ("weak-now", "vulnerable-to-quantum", "hybrid", "pq-ready", "not-affected", "non-security-use")
_CLASS_RANK = {klass: rank for rank, klass in enumerate(ASSET_CLASSES)}
_FAMILY_RANK = {family: rank for rank, family in enumerate(CRYPTO_FAMILIES)}


def _names(value: Any) -> list[str]:
    return sorted({str(item).strip() for item in value if str(item).strip()}) if isinstance(value, list) else []


def _link(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "key": f"{row.get('scan_id') or ''}:{row.get('finding_id') or ''}",
        "occurrence_id": str(row.get("id") or "") or None,
        "agents": _names(row.get("affected_agents")),
        "servers": _names(row.get("affected_servers")),
    }


def _links(request: Request, window_days: int | None, scan_id: str | None, warnings: list[str]) -> dict[str, dict[str, Any]]:
    snapshot = current_findings_snapshot(
        request,
        max_findings=MAX_LINKED_FINDINGS,
        lane="crypto",
        window_days=window_days,
        scan_id=scan_id,
        project_graph_reachability=False,
        row_projection=_link,
    )
    if snapshot["completeness"]["status"] != "complete":
        warnings.append(f"Agent and MCP server links read the first {MAX_LINKED_FINDINGS} crypto findings.")
    return {row["key"]: row for row in snapshot["findings"]}


def _scan_id(job: Any) -> str:
    """The scan identity finding rows carry: the report's own scan id, else the job id."""
    result = job.result if isinstance(job.result, dict) else {}
    return str(result.get("scan_id") or job.job_id)


def _row(asset: CryptoAsset, job: Any, links: dict[str, dict[str, Any]]) -> dict[str, Any]:
    finding_id = crypto_finding_id(asset) if asset.classification in FINDING_CLASSES else None
    scan_id = _scan_id(job)
    link = links.get(f"{scan_id}:{finding_id}", {}) if finding_id else {}
    return {
        "key": f"{scan_id}:{crypto_finding_id(asset)}",
        "finding_id": finding_id,
        "occurrence_id": link.get("occurrence_id"),
        "asset_type": asset.asset_type,
        "material_type": asset.material_type,
        "algorithm": sanitize_text(asset.algorithm, max_len=80),
        "variant": sanitize_text(asset.variant, max_len=120),
        "family": algorithm_family(asset.algorithm),
        "primitive": asset.primitive,
        "classification": asset.classification,
        "file": sanitize_text(asset.file, max_len=500),
        "line": asset.line,
        "api": sanitize_text(asset.api, max_len=120),
        "language": asset.language,
        "agents": link.get("agents", []),
        "servers": link.get("servers", []),
        "last_seen": job.completed_at or job.created_at,
        "scan_id": scan_id,
    }


def _collect(jobs: list[Any], links: dict[str, dict[str, Any]], warnings: list[str]) -> tuple[list[dict[str, Any]], bool]:
    rows: dict[str, dict[str, Any]] = {}
    for job in sorted(jobs, key=lambda item: str(item.completed_at or item.created_at or ""), reverse=True):
        result = job.result if isinstance(job.result, dict) else {}
        inventory = result.get("ai_inventory") if isinstance(result.get("ai_inventory"), dict) else {}
        block = inventory.get("crypto_bom") if isinstance(inventory, dict) else None
        raw = block.get("assets") if isinstance(block, dict) else None
        for item in raw if isinstance(raw, list) else []:
            if len(rows) >= MAX_ASSETS:
                warnings.append(f"Crypto inventory is bounded to the newest {MAX_ASSETS} assets.")
                return list(rows.values()), True
            if isinstance(item, dict) and str(item.get("classification") or "") in _CLASS_RANK:
                row = _row(CryptoAsset.from_dict(item), job, links)
                rows.setdefault(row["key"], row)
    return list(rows.values()), False


def _matches(row: dict[str, Any], needle: str, filters: dict[str, str | None]) -> bool:
    if filters["crypto_class"] and row["classification"] != filters["crypto_class"]:
        return False
    if filters["crypto_family"] and row["family"] != filters["crypto_family"]:
        return False
    if filters["agent"] and filters["agent"] not in row["agents"]:
        return False
    if filters["server"] and filters["server"] not in row["servers"]:
        return False
    if not needle:
        return True
    haystack = (row["variant"], row["algorithm"], row["file"], row["api"], *row["agents"], *row["servers"])
    return any(needle in str(value).lower() for value in haystack)


def _top(counter: Counter[str]) -> list[dict[str, Any]]:
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:TOP_REACH]
    return [{"name": name, "count": count} for name, count in ranked]


def _facets(rows: list[dict[str, Any]]) -> dict[str, Any]:
    classes = Counter(row["classification"] for row in rows)
    families = Counter(row["family"] for row in rows)
    return {
        "by_class": {klass: classes[klass] for klass in ASSET_CLASSES},
        "by_family": [{"family": family, "count": families[family]} for family in CRYPTO_FAMILIES if families[family]],
        "agents": _top(Counter(name for row in rows for name in row["agents"])),
        "servers": _top(Counter(name for row in rows for name in row["servers"])),
        "unlinked_findings": sum(1 for row in rows if row["finding_id"] and not row["agents"] and not row["servers"]),
    }


def _sort_key(row: dict[str, Any]) -> tuple[int, int, str, int, str]:
    return (_CLASS_RANK[row["classification"]], _FAMILY_RANK.get(row["family"], 99), row["file"], row["line"] or 0, row["key"])


@finding_read_snapshot
def crypto_asset_page(
    request: Request,
    *,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    window_days: int | None = None,
    scan_id: str | None = None,
    **filters: str | None,
) -> dict[str, Any]:
    """One page of the request tenant's current crypto inventory, its filtered total and its facets."""
    warnings: list[str] = []
    links = _links(request, window_days, scan_id, warnings)
    days = time_window.normalize_window_days(window_days)
    jobs = current_scan_jobs(_completed_jobs_for_tenant(_tenant_id(request)), since=time_window.window_since_iso(days), scan_id=scan_id)
    rows, bounded = _collect(list(jobs), links, warnings)
    needle = (q or "").strip().lower()
    wanted = {name: filters.get(name) for name in ("crypto_class", "crypto_family", "agent", "server")}
    matched = sorted((row for row in rows if _matches(row, needle, wanted)), key=_sort_key)
    return {
        "schema_version": "1",
        "basis": "crypto inventory of the current scans; links from the scan-time finding",
        "window": time_window.window_metadata(days),
        "facets": _facets(rows),
        "assets": matched[offset : offset + limit],
        "total": len(matched),
        "limit": limit,
        "offset": offset,
        "has_more": offset + limit < len(matched),
        "approximate": bounded or bool(warnings),
        "warnings": list(dict.fromkeys(warnings)),
    }
