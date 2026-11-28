"""The CLI prints one package-scoped clean verdict, never two contradictory ones."""

import io
import json
from types import SimpleNamespace

import pytest
from rich.console import Console

from agent_bom.cli.agents.scan_pipeline import matching
from agent_bom.cli.agents.scan_pipeline.state import ScanState
from agent_bom.parsers.sbom_context import load_sbom_agents
from agent_bom.scanners import package_scan, state


@pytest.fixture
def complete_agents(tmp_path):
    path = tmp_path / "bom.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"type": "library", "name": "flask", "version": "3.1.3", "purl": "pkg:pypi/flask@3.1.3"}],
                "compositions": [{"aggregate": "complete"}],
            }
        )
    )
    agents, _ = load_sbom_agents(str(path), None)
    return agents


def _opts():
    return SimpleNamespace(
        enrich=False, nvd_api_key=None, blast_radius_depth=1, compliance=False, transitive=False, offline=False, demo=False, quiet=False
    )


@pytest.mark.parametrize("warned", [False, True])
def test_cli_scan_prints_the_clean_verdict_once_and_scoped_to_packages(complete_agents, monkeypatch, warned):
    output = io.StringIO()
    con = Console(file=output, width=200)
    monkeypatch.setattr(package_scan, "console", con)
    state.reset_scan_warnings()

    async def clean_lookup(*args, **kwargs):
        if warned:
            state.record_scan_warning("advisory lookup incomplete")
        return 0

    monkeypatch.setattr("agent_bom.scanners.scan_packages", clean_lookup)
    monkeypatch.setattr("agent_bom.scanners.package_scan.start_default_kev_prefetch", lambda **_: None)
    monkeypatch.setattr("agent_bom.scanners.package_scan.join_default_kev_catalog", lambda *a, **k: None)
    st = ScanState(agents=complete_agents, con=con)
    try:
        matching._scan_agents(_opts(), st, show_scan_banner=False)
        st.scan_warnings = state.consume_scan_warnings()
        matching._print_scan_verdict(_opts(), st, 0)
    finally:
        state.reset_scan_warnings()
    text = output.getvalue()
    assert "No known vulnerabilities found" not in text
    if warned:
        assert text.count("vulnerabilities confirmed") == 1, text
        assert "No package vulnerabilities confirmed" in text
    else:
        assert text.count("No known package vulnerabilities found") == 1, text


def test_library_callers_keep_the_scanner_verdict(complete_agents, monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(package_scan, "console", Console(file=output, width=200))

    async def clean_lookup(*args, **kwargs):
        return 0

    monkeypatch.setattr("agent_bom.scanners.scan_packages", clean_lookup)
    import asyncio

    asyncio.run(package_scan.scan_agents(complete_agents, show_scan_banner=False))
    assert "No known vulnerabilities found" in output.getvalue()


def test_cli_verdict_keeps_possibly_affected_candidates_visible():
    output = io.StringIO()
    con = Console(file=output, width=200)
    package = SimpleNamespace(name="flask", version="3.1.3", ecosystem="pypi", possibly_affected=[{"id": "GHSA-x"}])
    agents = [SimpleNamespace(mcp_servers=[SimpleNamespace(packages=[package])])]
    st = ScanState(agents=agents, con=con)
    matching._print_scan_verdict(_opts(), st, 0)
    text = output.getvalue()
    assert "0 package vulnerabilities confirmed; 1 possibly affected (review required)" in text
    assert "No known" not in text
