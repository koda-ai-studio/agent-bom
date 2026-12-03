"""The EPSS join every scan runs, independent of ``--enrich``.

Severity alone ranks a 0.1% and a 94% exploit probability the same, so a plain
scan scores its CVEs too. Online it asks FIRST only for CVEs still unscored,
in the bounded batches :mod:`agent_bom.scanners.epss_backfill` enforces; offline
it reads only the local cache or air-gap bundle. It never fails the scan.
``AGENT_BOM_EPSS_DEFAULT_JOIN=cache`` keeps it to local caches, ``off`` disables it.
"""

from __future__ import annotations

import asyncio
import logging

from agent_bom import enrichment
from agent_bom.config import default_join_mode
from agent_bom.core.suppression_score import risk_rank_key
from agent_bom.models import BlastRadius, Vulnerability
from agent_bom.scanners import epss_backfill as _epss
from agent_bom.scanners.enrichment_apply import apply_epss_entry, vuln_cve_ids

_logger = logging.getLogger(__name__)

#: Wall-clock budget for the whole default join; ``--enrich`` keeps its own.
_DEFAULT_EPSS_JOIN_TIMEOUT_SECONDS = 15.0
_OFF = frozenset({"0", "off", "false", "no"})


async def _scores(cve_ids: list[str], *, local_only: bool) -> dict[str, dict]:
    if local_only:
        return enrichment._cached_epss_scores(cve_ids, allow_stale=True, offline=True)
    async with enrichment.create_client(timeout=_DEFAULT_EPSS_JOIN_TIMEOUT_SECONDS) as client:
        return await enrichment.fetch_epss_scores(cve_ids, client) or {}


def _fetch(cve_ids: list[str], *, local_only: bool) -> dict[str, dict]:
    return asyncio.run(asyncio.wait_for(_scores(cve_ids, local_only=local_only), timeout=_DEFAULT_EPSS_JOIN_TIMEOUT_SECONDS))


def join_default_epss_scores(blast_radii: list[BlastRadius], *, offline: bool) -> int:
    """Join EPSS onto a scan that ran without ``--enrich``; return findings newly scored."""
    if not blast_radii:
        return 0
    mode = default_join_mode("AGENT_BOM_EPSS_DEFAULT_JOIN")
    if mode in _OFF:
        return 0
    vulns: list[Vulnerability] = list({id(br.vulnerability): br.vulnerability for br in blast_radii}.values())
    targets = _epss.unscored_cve_ids(vulns)
    if not targets:
        return 0
    _epss.reset_epss_state()
    scored_before = {id(v) for v in vulns if v.epss_score is not None}
    local_only = mode == "cache" or enrichment._offline_enrichment_enabled(offline=offline)
    try:
        data = _fetch(targets, local_only=local_only)
    except Exception as exc:  # noqa: BLE001 - EPSS is ranking context; the scan result stands
        _logger.warning("EPSS join unavailable: %s", type(exc).__name__)
        return 0
    newly = sum(1 for v in vulns if id(v) not in scored_before and apply_epss_entry(v, vuln_cve_ids(v), data))
    outcome = _epss.last_epss_fetch_outcome() or _epss.EpssFetchOutcome(scores=dict(data), cached=set(data))
    _epss.record_epss_source_summary(_epss.summarize_epss_sources(vulns, scored_before=scored_before, outcome=outcome))
    if newly:
        if not local_only:
            enrichment._save_enrichment_cache()
        for br in blast_radii:
            br.calculate_risk_score()
        blast_radii.sort(key=risk_rank_key)
    return newly
