"""Apply bounded NVD point lookups, keeping partial enrichment distinct from a successful sync."""

from __future__ import annotations

import sqlite3
import urllib.parse
from typing import Any

from agent_bom import http_client
from agent_bom.db.sync_common import _BATCH_SIZE, _logger, _update_sync_meta
from agent_bom.db.sync_nvd_window import NvdRateLimiter
from agent_bom.db.sync_parsing import _extract_nvd_cve_fields


def _apply_nvd_fields(conn: sqlite3.Connection, row_id: str, fields: dict[str, Any]) -> bool:
    """Merge a single enrichment into the original advisory, preserving absent fields."""
    score = fields["cvss_score"]
    weaknesses = fields["cwe_ids"]
    if score is None and not weaknesses:
        return False

    merged = None
    if weaknesses:
        row = conn.execute("SELECT cwe_ids FROM vulns WHERE id=?", (row_id,)).fetchone()
        existing = row[0].split(",") if row and row[0] else []
        merged = ",".join(sorted((set(existing) | set(weaknesses)) - {""}))

    if score is None:
        conn.execute("UPDATE vulns SET cwe_ids=? WHERE id=?", (merged, row_id))
    else:
        conn.execute(
            "UPDATE vulns SET cvss_score=?, cvss_vector=?, severity=?, cwe_ids=COALESCE(?, cwe_ids) WHERE id=?",
            (score, fields["cvss_vector"], fields["severity"], merged, row_id),
        )
    return True


def enrich_targets(
    conn: sqlite3.Connection,
    row_targets: list[tuple[str, str]],
    *,
    base_url: str,
    api_key: str | None,
    limiter: NvdRateLimiter,
    total_candidates: int,
    max_entries: int,
) -> int:
    # The key belongs in the request header only.
    headers = {"Accept": "application/json", **({"apiKey": api_key} if api_key else {})}
    enriched = 0
    failures = 0
    stopped = False

    for row_id, cve_id in row_targets:
        fetch_url = f"{base_url}?{urllib.parse.urlencode({'cveId': cve_id})}"
        if not limiter.acquire():
            stopped = True
            break
        try:
            data = http_client.fetch_json(fetch_url, timeout=30, headers=headers)
            items = data.get("vulnerabilities") if isinstance(data, dict) else None
            if not isinstance(items, list) or (items and (not isinstance(items[0], dict) or not isinstance(items[0].get("cve"), dict))):
                raise ValueError("Invalid NVD response")
        except Exception:  # broad-except: an upstream failure must preserve completed enrichments and mark this run partial
            failures += 1
            continue

        if items and _apply_nvd_fields(conn, row_id, _extract_nvd_cve_fields(items[0].get("cve") or {})):
            enriched += 1
            if enriched % _BATCH_SIZE == 0:
                conn.commit()
                _logger.debug("NVD enriched %d CVEs …", enriched)

    if row_targets:
        conn.commit()
    _update_sync_meta(
        conn,
        "nvd",
        enriched,
        {
            "mode": "enrichment_only",
            "candidate_rows": total_candidates,
            "selected_rows": len(row_targets),
            "max_entries": max_entries,
            "cap_hit": total_candidates > max_entries,
            **(
                {"status": "partial", "partial_reason": "enrichment_failed", "sync_failed": True, "failed_requests": failures}
                if failures
                else {"status": "partial", "partial_reason": "time_budget"}
                if stopped
                else {}
            ),
        },
    )
    _logger.info("NVD enrichment: %d CVEs updated, %d requests failed", enriched, failures)
    return enriched
