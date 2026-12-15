"""The severity-gate exit reason names the tripping finding's own category, not its broad bucket."""

from __future__ import annotations

import json
from types import SimpleNamespace

from click.testing import CliRunner

from agent_bom.cli import main
from agent_bom.cli.agents._post import severity_gate_reason
from agent_bom.finding import FindingType


def test_bucketed_finding_is_named_by_its_category() -> None:
    finding = SimpleNamespace(
        severity="critical",
        finding_type=FindingType.PROMPT_SECURITY,
        is_malicious=False,
        evidence={"category": "plaintext_secret"},
    )
    report = SimpleNamespace(to_findings=lambda: [finding], iac_findings_data=None)
    ctx = SimpleNamespace(blast_radii=[], delta_result=None, report=report)

    assert severity_gate_reason(ctx, "high") == "found critical finding (plaintext secret)"


def test_mcp_plaintext_secret_scan_exits_naming_the_secret(tmp_path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "node",
                        "args": ["server.js"],
                        "env": {"DATABASE_URL": "postgres://app:PLACEHOLDER-fixture-pw@db.invalid/app"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        main,
        ["scan", "-p", str(project), "--no-discover", "--no-scan", "--no-auto-update-db", "--fail-on-severity", "high"],
        catch_exceptions=False,
    )

    assert result.exit_code == 1, result.output
    reason = " ".join(result.output.split())
    assert "finding (plaintext secret)" in reason
    assert "(PROMPT_SECURITY)" not in reason
    assert "PLACEHOLDER-fixture-pw" not in result.output
