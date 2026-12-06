"""Crypto lane summary: counts by algorithm family and readiness class, affected agents and servers, inventory.

Finding counts walk the same bounded current-finding stream ``/v1/findings``
lists for ``lane=crypto`` (open occurrences, the requested read window), so a
cell always drills into a list of exactly that many rows. Post-quantum and
other informational uses never become findings; they are counted from the
CBOM blocks of the tenant's current scans. Every bound that is hit is reported
as ``approximate`` with a warning, never as a complete count.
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
from agent_bom.cbom.families import CRYPTO_FAMILIES, CRYPTO_FINDING_CLASSES, algorithm_family

MAX_FINDINGS = 50_000
MAX_INVENTORY_SCANS = 200
MAX_INVENTORY_ASSETS_PER_SCAN = 5_000
TOP_AFFECTED = 10
INVENTORY_CLASSES = ("weak-now", "vulnerable-to-quantum", "pq-ready", "hybrid", "not-affected", "non-security-use")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _names(value: Any) -> list[str]:
    return sorted({str(item).strip() for item in value if str(item).strip()}) if isinstance(value, list) else []


def _project(row: dict[str, Any]) -> dict[str, Any]:
    evidence = _dict(row.get("evidence"))
    return {
        "class": str(evidence.get("quantum_readiness") or ""),
        "family": algorithm_family(evidence.get("algorithm")),
        "agents": _names(row.get("affected_agents")),
        "servers": _names(row.get("affected_servers")),
    }


def _matrix(counts: Counter[tuple[str, str]], classes: tuple[str, ...]) -> list[dict[str, Any]]:
    rows = []
    for family in CRYPTO_FAMILIES:
        cells = {klass: counts[(family, klass)] for klass in classes}
        rows.append({"family": family, **cells, "total": sum(cells.values())})
    return rows


def _top(counter: Counter[str]) -> list[dict[str, Any]]:
    return [{"name": name, "count": count} for name, count in sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:TOP_AFFECTED]]


def _finding_block(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    cells: Counter[tuple[str, str]] = Counter()
    agents: Counter[str] = Counter()
    servers: Counter[str] = Counter()
    unlinked = 0
    for row in rows:
        if row["class"] in CRYPTO_FINDING_CLASSES:
            cells[(row["family"], row["class"])] += 1
        agents.update(row["agents"])
        servers.update(row["servers"])
        unlinked += not row["agents"] and not row["servers"]
    by_class = {klass: sum(cells[(family, klass)] for family in CRYPTO_FAMILIES) for klass in CRYPTO_FINDING_CLASSES}
    findings = {"total": len(rows), "by_class": by_class, "by_family": _matrix(cells, CRYPTO_FINDING_CLASSES)}
    affected = {
        "agents": _top(agents),
        "servers": _top(servers),
        "agent_total": len(agents),
        "server_total": len(servers),
        "unlinked": unlinked,
    }
    return findings, affected


def _crypto_block(job: Any) -> dict[str, Any] | None:
    block = _dict(_dict(job.result).get("ai_inventory")).get("crypto_bom")
    return block if isinstance(block, dict) else None


def _inventory_block(jobs: list[Any], warnings: list[str]) -> dict[str, Any]:
    cells: Counter[tuple[str, str]] = Counter()
    scans = files = assets = 0
    approximate = len(jobs) > MAX_INVENTORY_SCANS
    if approximate:
        warnings.append(f"Crypto inventory counts the newest {MAX_INVENTORY_SCANS} of {len(jobs)} current scans.")
    for job in jobs[-MAX_INVENTORY_SCANS:]:
        block = _crypto_block(job)
        if block is None:
            continue
        scans += 1
        files += int(block.get("files_scanned") or 0)
        raw: list[Any] = block["assets"] if isinstance(block.get("assets"), list) else []
        if len(raw) > MAX_INVENTORY_ASSETS_PER_SCAN:
            approximate = True
            warnings.append(f"Crypto inventory of one scan is bounded to {MAX_INVENTORY_ASSETS_PER_SCAN} assets.")
        for asset in raw[:MAX_INVENTORY_ASSETS_PER_SCAN]:
            if isinstance(asset, dict) and str(asset.get("classification") or "") in INVENTORY_CLASSES:
                cells[(algorithm_family(asset.get("algorithm")), str(asset["classification"]))] += 1
                assets += 1
    by_class = {klass: sum(cells[(family, klass)] for family in CRYPTO_FAMILIES) for klass in INVENTORY_CLASSES}
    return {
        "scans": scans,
        "files_scanned": files,
        "assets": assets,
        "by_class": by_class,
        "by_family": _matrix(cells, INVENTORY_CLASSES),
        "approximate": approximate,
    }


@finding_read_snapshot
def crypto_summary(request: Request, *, window_days: int | None = None, scan_id: str | None = None) -> dict[str, Any]:
    """Crypto lane counts for the request tenant over the requested read window."""
    snapshot = current_findings_snapshot(
        request,
        max_findings=MAX_FINDINGS,
        lane="crypto",
        window_days=window_days,
        scan_id=scan_id,
        project_graph_reachability=False,
        row_projection=_project,
    )
    warnings = [str(item) for item in snapshot["warnings"]]
    findings, affected = _finding_block(snapshot["findings"])
    days = time_window.normalize_window_days(window_days)
    jobs = current_scan_jobs(_completed_jobs_for_tenant(_tenant_id(request)), since=time_window.window_since_iso(days), scan_id=scan_id)
    inventory = _inventory_block(list(jobs), warnings)
    finding_bound = snapshot["completeness"]["status"] != "complete"
    return {
        "schema_version": "1",
        "basis": "current open crypto-lane finding occurrences; inventory from the current scans' CBOM",
        "window": time_window.window_metadata(days),
        "findings": findings,
        "affected": affected,
        "inventory": inventory,
        "approximate": finding_bound or inventory["approximate"],
        "warnings": list(dict.fromkeys(warnings)),
    }
