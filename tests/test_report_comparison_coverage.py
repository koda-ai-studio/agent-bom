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
