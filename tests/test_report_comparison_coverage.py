"""A missing finding is not resolution evidence from an incomplete rescan."""

from __future__ import annotations

import json
from copy import deepcopy

import pytest

from agent_bom.baseline import compare_reports
from agent_bom.history import diff_reports


def _reports():
    baseline = {
        "generated_at": "2026-12-01T00:00:00Z",
        "scan_run": {"outcome": "complete", "scopes": [], "issues": []},
        "scan_sources": ["project"],
        "project_inventory": {"repository_context": {"scope_id": "repository-a"}},
        "blast_radius": [{"vulnerability_id": "CVE-2025-0001", "package": "example@1", "ecosystem": "pypi"}],
    }
    current = deepcopy(baseline)
    current.update(generated_at="2026-12-02T00:00:00Z", blast_radius=[])
    return baseline, current


@pytest.mark.parametrize("outcome", ["partial", "failed", "unknown"])
def test_incomplete_current_scan_cannot_resolve_findings(outcome):
    baseline, current = _reports()
    current["scan_run"]["outcome"] = outcome
    result = diff_reports(baseline, current)
    assert result["summary"]["resolved_findings"] == 0
    assert result["summary"]["unverified_absences"] == 1
    assert result["comparison"]["status"] == "unavailable"
    governance = compare_reports(baseline, current)
    assert governance.resolved_count == 0
    assert governance.improving is False
    assert governance.to_dict()["unverified_absences"] == 1


@pytest.mark.parametrize(
    "change",
    ["missing_run", "warning", "scope", "order", "requested_scope", "truncated", "missing_scope", "no_scan", "performance", "tenant"],
)
def test_missing_or_incompatible_evidence_cannot_resolve_findings(change):
    baseline, current = _reports()
    if change == "missing_run":
        current.pop("scan_run")
    elif change == "warning":
        current["coverage_warnings"] = ["advisory lookup incomplete"]
    elif change == "scope":
        current["project_inventory"]["repository_context"]["scope_id"] = "repository-b"
    elif change == "order":
        current["generated_at"] = baseline["generated_at"]
    elif change == "requested_scope":
        current["scan_run"]["scopes"] = [{"name": "packages", "status": "skipped", "requested": True}]
    elif change == "truncated":
        current["truncated"] = True
    elif change == "no_scan":
        current["scan_run"]["issues"] = [{"code": "vulnerability_scan_skipped", "affects_coverage": False}]
    elif change == "performance":
        current["scan_performance"] = {"coverage_state": "incomplete"}
    elif change == "tenant":
        current["tenant_id"] = "tenant-b"
    else:
        current.pop("project_inventory")
    assert diff_reports(baseline, current)["summary"]["resolved_findings"] == 0
    assert compare_reports(baseline, current).resolved_count == 0


def test_later_complete_scan_of_the_same_scope_can_resolve_findings():
    baseline, current = _reports()
    result = diff_reports(baseline, current)
    assert result["summary"]["resolved_findings"] == 1
    assert result["summary"]["unverified_absences"] == 0
    assert result["comparison"]["status"] == "comparable"
    assert compare_reports(baseline, current).resolved_count == 1


def test_cli_keeps_unverified_evidence_visible_and_returns_nonzero(tmp_path):
    from click.testing import CliRunner

    from agent_bom.cli._history import diff_cmd

    baseline, current = _reports()
    current["scan_run"]["outcome"] = "partial"
    paths = [tmp_path / "baseline.json", tmp_path / "current.json"]
    for path, report in zip(paths, (baseline, current)):
        path.write_text(json.dumps(report))
    runner = CliRunner()
    for args in ([], ["--quiet"], ["--format", "json"]):
        result = runner.invoke(diff_cmd, [*(str(path) for path in paths), *args])
        assert result.exit_code == 1
        assert "unverified" in result.output.lower() or "unavailable" in result.output
    assert "1 resolved" not in result.output


def test_repeat_scan_summary_preserves_coverage_and_target_identity():
    from agent_bom.storage import last_scan_summary as memory

    baseline, current = _reports()
    current["scan_run"]["issues"] = [{"affects_coverage": True}]
    old = memory.build_summary(baseline, outcome="complete", scope_id="target-a")
    new = memory.build_summary(current, outcome="complete", scope_id="target-a")
    change = memory.compare(old, new)
    assert change.resolved_findings == 0
    assert change.unverified_absences == 1
    assert memory.trend_payload(change)["direction"] == "unknown"
    assert "unverified" in memory.delta_line(change)


def _ordinary_report(path, *, source="local", sources=("agent_discovery",), day=1):
    from datetime import datetime, timezone

    from agent_bom.models import Agent, AgentType, AIBOMReport, MCPServer
    from agent_bom.output.json_fmt import to_redacted_json

    agent = Agent("assistant", AgentType.CUSTOM, path, source=source, mcp_servers=[MCPServer(name="tools", command="node")])
    report = AIBOMReport(agents=[agent], scan_sources=list(sources), generated_at=datetime(2026, 12, day, tzinfo=timezone.utc))
    return to_redacted_json(report)


@pytest.mark.parametrize(
    ("target", "source", "sources"),
    [
        ("/one/private-mcp.json", "local", ()),
        ("/one/config.json", "local", ("agent_discovery",)),
        ("docker://example/app:latest", "image", ("image",)),
    ],
)
def test_exported_nonproject_reports_restore_diff_and_baseline(tmp_path, target, source, sources):
    from click.testing import CliRunner

    from agent_bom.cli._history import diff_cmd
    from agent_bom.sdk import diff

    previous, current = [_ordinary_report(target, source=source, sources=sources, day=i) for i in (1, 2)]
    previous["blast_radius"] = _reports()[0]["blast_radius"]
    assert diff_reports(previous, current)["summary"]["resolved_findings"] == 1
    assert compare_reports(previous, current).resolved_count == 1
    assert diff(previous, current).summary["resolved_findings"] == 1
    assert target not in previous["comparison_scope_id"]
    paths = [tmp_path / name for name in ("before.json", "after.json")]
    for path, report in zip(paths, (previous, current)):
        path.write_text(json.dumps(report))
    result = CliRunner().invoke(diff_cmd, [*map(str, paths), "--quiet"])
    assert result.exit_code == 0, result.output
    current["scan_run"]["outcome"] = "partial"
    assert diff_reports(previous, current)["summary"]["unverified_absences"] == 1


def test_unidentified_or_different_targets_cannot_resolve():
    previous = _ordinary_report("/one/config.json")
    previous["blast_radius"] = _reports()[0]["blast_radius"]
    for current in (
        _ordinary_report("/two/config.json", day=2),
        _ordinary_report("/one/config.json", source="another", day=2),
        _ordinary_report("/one/config.json", sources=("image",), day=2),
        _ordinary_report("", day=2),
    ):
        assert diff_reports(previous, current)["summary"]["unverified_absences"] == 1
    assert "comparison_scope_id" not in _ordinary_report("")


def test_scope_requires_all_targets_and_ignores_order_and_package_churn():
    from agent_bom.discovery.carriers import build_image_carrier
    from agent_bom.models import Agent, AgentType, AIBOMReport, Package
    from agent_bom.output.json_fmt import to_json

    image = build_image_carrier("example/app:latest", [])
    client = Agent("editor", AgentType.CUSTOM, "/work/mcp.json")
    report = AIBOMReport(agents=[image, client], scan_sources=["agent_discovery", "image"])
    scope = to_json(report)["comparison_scope_id"]
    report.agents.reverse()
    image.mcp_servers[0].packages.append(Package(name="example", version="2", ecosystem="pypi"))
    assert to_json(report)["comparison_scope_id"] == scope
    client.config_path = "<path:mcp.json>"
    assert "comparison_scope_id" not in to_json(report)
    report.agents = [image]
    assert to_json(report)["comparison_scope_id"] != scope
    report.agents.clear()
    assert "comparison_scope_id" not in to_json(report)


def test_project_and_legacy_reports_keep_their_own_evidence_rules():
    from agent_bom.models import Agent, AgentType, AIBOMReport
    from agent_bom.output.json_fmt import to_json

    report = AIBOMReport(agents=[Agent("editor", AgentType.CUSTOM, "/work/mcp.json")])
    report.project_inventory_data = _reports()[0]["project_inventory"]
    assert "comparison_scope_id" not in to_json(report)
    previous = _ordinary_report("/work/mcp.json")
    previous.pop("comparison_scope_id")
    assert diff_reports(previous, _ordinary_report("/work/mcp.json", day=2))["comparison"]["reason"] == "missing_scope_identity"
