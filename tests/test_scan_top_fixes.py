"""End-of-scan top fixes for scans whose report is written to a file."""

from __future__ import annotations

from datetime import datetime, timezone

from click.testing import CliRunner

from agent_bom.cli import main
from agent_bom.cli.agents.scan_pipeline.top_fixes import top_fix_lines
from agent_bom.finding import Asset, Finding, FindingSource, FindingType
from agent_bom.models import AIBOMReport


def _finding(index: int, name: str, severity: str, fixed: str | None, *, malicious: bool = False) -> Finding:
    return Finding(
        id=f"finding-{index}",
        finding_type=FindingType.CVE,
        source=FindingSource.SBOM,
        asset=Asset(name=name, asset_type="package"),
        severity=severity,
        title=f"CVE-2026-{index:04} in {name}",
        cve_id=f"CVE-2026-{index:04}",
        fixed_version=fixed,
        risk_score=8.0 - index,
        evidence={"package_name": name, "package_version": "1.0.0", "ecosystem": "pypi", "package_is_malicious": malicious},
    )


def _report(*findings: Finding) -> AIBOMReport:
    report = AIBOMReport(generated_at=datetime(2026, 1, 1, tzinfo=timezone.utc), tool_version="0.0.0-test")
    report.findings.extend(findings)
    return report


def test_top_fixes_lead_with_removals_then_upgrades_and_stop_at_three() -> None:
    report = _report(
        _finding(0, "alpha", "critical", "2.0.0"),
        _finding(1, "alpha", "high", "2.1.0"),
        _finding(2, "bravo", "high", "3.0.0"),
        _finding(3, "charlie", "medium", "1.5.0"),
        _finding(4, "delta", "low", "1.2.0"),
        _finding(5, "unfixed", "critical", None),
        _finding(6, "evil-pkg", "critical", "9.9.9", malicious=True),
    )

    lines = top_fix_lines(report)
    text = "\n".join(lines)

    assert lines[0] == "Top fixes (3 of 5 actionable):"
    numbered = [line for line in lines if line[:3] in {"1. ", "2. ", "3. "}]
    assert len(numbered) == 3
    assert numbered[0].startswith("1. Remove evil-pkg")
    assert numbered[1].startswith("2. Upgrade alpha 1.0.0 → 2.1.0") and "2 advisories" in numbered[1]
    assert "pip install" in text
    assert "4." not in text
    assert "unfixed" not in text, "a package with no fix is not a top fix"


def test_top_fixes_are_empty_without_an_actionable_fix() -> None:
    assert top_fix_lines(_report()) == []
    assert top_fix_lines(_report(_finding(0, "unfixed", "critical", None))) == []


def test_file_output_scan_ends_with_top_fixes_and_a_next_step(tmp_path) -> None:
    out = tmp_path / "agent-bom-report.html"
    result = CliRunner().invoke(main, ["scan", "--demo", "--offline", "-f", "html", "-o", str(out)])

    assert out.is_file()
    written = result.output.index("HTML report written")
    fixes = result.output.index("Top fixes (")
    assert written < fixes
    tail = result.output[fixes:]
    assert "1. " in tail
    assert "Next:" in tail and "--remediate remediation.md" in tail
    assert "scan --demo --offline --remediate remediation.md" in " ".join(tail.split())
    assert "See the security graph in the local dashboard" in tail
    assert "quickstart --run --offline --open" in " ".join(tail.split())


def test_console_and_quiet_scans_do_not_repeat_top_fixes(tmp_path) -> None:
    runner = CliRunner()
    console = runner.invoke(main, ["scan", "--demo", "--offline"])
    quiet = runner.invoke(main, ["scan", "--demo", "--offline", "-q", "-f", "json", "-o", str(tmp_path / "r.json")])

    assert "Top fixes (" not in console.output
    assert "Top fixes (" not in quiet.output


def test_json_written_to_stdout_stays_parseable() -> None:
    import json

    result = CliRunner().invoke(main, ["scan", "--demo", "--offline", "-f", "json"])

    payload = json.loads(result.output[result.output.index("{") :])
    assert payload
    assert "Top fixes (" not in result.output


def _risk(
    index: int,
    severity: str,
    title: str,
    *,
    risk: float,
    agents: list[str] | None = None,
    fix: str | None = None,
    kind: FindingType = FindingType.PROMPT_SECURITY,
) -> Finding:
    return Finding(
        id=f"risk-{index}",
        finding_type=kind,
        source=FindingSource.MCP_SCAN,
        asset=Asset(name=f"server-{index}", asset_type="mcp_server"),
        severity=severity,
        title=title,
        risk_score=risk,
        affected_agents=agents or [],
        remediation_guidance=fix,
    )


_REACH = "AI agent can reach a credential or privileged tool: cursor → github → GITHUB_TOKEN"


def test_top_risks_list_high_and_critical_reach_findings_first() -> None:
    from agent_bom.cli.agents.scan_pipeline.top_fixes import top_risk_lines

    report = _report(
        _risk(0, "high", "MCP plaintext secret on github", risk=8.0, agents=["cursor"], fix="Rotate the value. Then move it."),
        _risk(1, "critical", "MCP plaintext secret on postgres", risk=9.0, agents=["cursor", "claude-desktop"], fix="Rotate it."),
        _risk(2, "low", "MCP schema risk MCP-TOOL-07-weak-description on browser_click (tool)", risk=2.0),
        _risk(3, "high", _REACH, risk=7.5, kind=FindingType.COMBINATION),
        _risk(4, "high", "MCP plaintext secret on slack", risk=8.0, agents=["cursor"], fix="Rotate the value. Then move it."),
        _finding(5, "alpha", "critical", "2.0.0"),
    )

    lines = top_risk_lines(report)
    text = "\n".join(lines)

    assert lines[0] == "Top risks (3 of 4 high or critical non-CVE findings):"
    numbered = [line for line in lines if line[:3] in {"1. ", "2. ", "3. "}]
    assert numbered[0] == "1. CRITICAL MCP plaintext secret on postgres (agents: cursor, claude-desktop)"
    assert numbered[1] == f"2. HIGH {_REACH}", "each kind leads once first"
    assert numbered[2].startswith("3. HIGH MCP plaintext secret on")
    assert "   Fix: Rotate it." in lines
    assert lines.count("   Fix: Rotate the value.") == 1, "first sentence only, and a repeated fix is printed once"
    assert "browser_click" not in text and "CVE-2026" not in text


def test_top_risks_are_empty_without_high_or_critical_non_cve_findings() -> None:
    from agent_bom.cli.agents.scan_pipeline.top_fixes import top_risk_lines

    assert top_risk_lines(_report(_risk(0, "medium", "MCP over permission on playwright", risk=6.0))) == []
    assert top_risk_lines(_report(_finding(0, "alpha", "critical", "2.0.0"))) == []


def test_reach_only_scan_still_ends_with_risks_and_a_next_step() -> None:
    from io import StringIO

    from rich.console import Console

    from agent_bom.cli.agents.scan_pipeline.top_fixes import print_top_fixes

    buffer = StringIO()
    con = Console(file=buffer, width=200, no_color=True)
    report = _report(_risk(0, "critical", "MCP plaintext secret on postgres", risk=9.0, agents=["cursor"], fix="Rotate it."))

    print_top_fixes(con, report, report_path="agent-bom-report.html", scan_target="")

    out = buffer.getvalue()
    assert "Top risks (1 of 1 high or critical non-CVE findings):" in out
    assert "Top fixes (" not in out
    assert "Next: open agent-bom-report.html" in out


def test_top_fix_headline_shows_worst_severity_and_why_the_tier() -> None:
    """A HIGH fix tiered P3 must not read as low priority: name the severity and the tier's reason."""
    report = _report(
        _finding(0, "requests", "high", "2.33.0"),
        _finding(1, "requests", "medium", "2.33.0"),
    )

    headline = top_fix_lines(report)[1]

    assert headline.startswith("1. Upgrade requests 1.0.0 → 2.33.0 (clears 2 advisories")
    assert "worst HIGH" in headline
    assert "P3: high severity; not known exploited, no credential reach" in headline
