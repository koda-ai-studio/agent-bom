"""A default scan joins EPSS; the join is bounded, cache-only offline, and never fails the scan."""

from __future__ import annotations

import pytest

from agent_bom.enrichment_posture import reset_enrichment_posture_for_tests
from agent_bom.models import Agent, AgentType, BlastRadius, MCPServer, Package, Severity, Vulnerability

_EPSS = {"CVE-2023-50447": {"score": 0.94, "percentile": 99.9, "date": "2026-12-01"}}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    from agent_bom import enrichment
    from agent_bom.scanners import epss_backfill

    reset_enrichment_posture_for_tests()
    epss_backfill.reset_epss_state()
    monkeypatch.setattr(enrichment, "_kev_cache", None)
    monkeypatch.setattr(enrichment, "_kev_cache_time", None)
    monkeypatch.setattr(enrichment, "_epss_file_cache", {})
    monkeypatch.setattr(enrichment, "_save_enrichment_cache", lambda: None)
    monkeypatch.setenv("AGENT_BOM_KEV_DEFAULT_JOIN", "off")
    monkeypatch.delenv("AGENT_BOM_EPSS_DEFAULT_JOIN", raising=False)
    yield
    reset_enrichment_posture_for_tests()
    epss_backfill.reset_epss_state()


def _estate() -> tuple[list[Agent], list[BlastRadius]]:
    quiet = Vulnerability(id="CVE-2023-4863", summary="libwebp heap overflow", severity=Severity.HIGH, cvss_score=8.8)
    exploited = Vulnerability(id="CVE-2023-50447", summary="pillow eval", severity=Severity.HIGH, cvss_score=8.1)
    pillow = Package(name="pillow", version="9.0.0", ecosystem="pypi", vulnerabilities=[quiet, exploited])
    server = MCPServer(name="srv", command="python", packages=[pillow])
    agent = Agent(name="agent", agent_type=AgentType.CLAUDE_DESKTOP, config_path="/tmp/a.json", mcp_servers=[server])
    radii = []
    for vuln in (quiet, exploited):
        br = BlastRadius(
            vulnerability=vuln, package=pillow, affected_servers=[server], affected_agents=[agent], exposed_credentials=[], exposed_tools=[]
        )
        br.calculate_risk_score()
        radii.append(br)
    return [agent], radii


def _patch_scan(monkeypatch, radii):
    from agent_bom.scanners import package_scan

    async def fake_scan_agents(agents, **_kwargs):
        return list(radii)

    monkeypatch.setattr(package_scan, "scan_agents", fake_scan_agents)


def test_default_scan_joins_epss_without_enrich(monkeypatch):
    from agent_bom import enrichment
    from agent_bom.scanners import epss_backfill
    from agent_bom.scanners.package_scan import scan_agents_sync

    asked: list[list[str]] = []

    async def fake_fetch(cve_ids, _client, **_kwargs):
        asked.append(list(cve_ids))
        epss_backfill.record_epss_fetch_outcome(epss_backfill.EpssFetchOutcome(scores=dict(_EPSS), live=set(_EPSS), requests=1))
        return dict(_EPSS)

    monkeypatch.setattr(enrichment, "fetch_epss_scores", fake_fetch)
    agents, radii = _estate()
    before = {br.vulnerability.id: br.risk_score for br in radii}
    _patch_scan(monkeypatch, radii)

    result = scan_agents_sync(agents, enable_enrichment=False, offline=False)

    assert asked == [["CVE-2023-4863", "CVE-2023-50447"]]
    by_id = {br.vulnerability.id: br for br in result}
    exploited = by_id["CVE-2023-50447"].vulnerability
    assert exploited.epss_score == 0.94 and exploited.epss_cve_id == "CVE-2023-50447"
    assert by_id["CVE-2023-4863"].vulnerability.epss_score is None
    assert by_id["CVE-2023-50447"].risk_score >= before["CVE-2023-50447"]
    summary = epss_backfill.epss_source_summary()
    assert summary is not None and summary.live_backfill == 1 and summary.unscored == 1


def test_offline_default_scan_reads_cache_and_never_fetches(monkeypatch):
    from agent_bom import enrichment
    from agent_bom.scanners.package_scan import scan_agents_sync

    async def boom(*_args, **_kwargs):
        raise AssertionError("offline EPSS join must not fetch")

    monkeypatch.setattr(enrichment, "fetch_epss_scores", boom)
    monkeypatch.setattr(enrichment, "_cached_epss_scores", lambda cve_ids, **_kw: {k: v for k, v in _EPSS.items() if k in cve_ids})
    agents, radii = _estate()
    _patch_scan(monkeypatch, radii)

    result = scan_agents_sync(agents, enable_enrichment=False, offline=True)

    assert {br.vulnerability.id: br.vulnerability.epss_score for br in result}["CVE-2023-50447"] == 0.94


def test_default_epss_join_can_be_turned_off(monkeypatch):
    from agent_bom import enrichment
    from agent_bom.scanners.package_scan import scan_agents_sync

    async def boom(*_args, **_kwargs):
        raise AssertionError("EPSS join is off")

    monkeypatch.setattr(enrichment, "fetch_epss_scores", boom)
    monkeypatch.setenv("AGENT_BOM_EPSS_DEFAULT_JOIN", "off")
    agents, radii = _estate()
    _patch_scan(monkeypatch, radii)

    result = scan_agents_sync(agents, enable_enrichment=False, offline=False)

    assert all(br.vulnerability.epss_score is None for br in result)


def test_unavailable_epss_never_fails_the_scan(monkeypatch):
    from agent_bom import enrichment
    from agent_bom.scanners.package_scan import scan_agents_sync

    async def down(*_args, **_kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(enrichment, "fetch_epss_scores", down)
    agents, radii = _estate()
    _patch_scan(monkeypatch, radii)

    result = scan_agents_sync(agents, enable_enrichment=False, offline=False)

    assert len(result) == 2 and all(br.vulnerability.epss_score is None for br in result)
