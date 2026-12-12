"""An advisory lookup is not proof of a changed installation."""

import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from agent_bom.cli._history import rescan_command
from agent_bom.scanners.state import record_coverage_warning


@pytest.mark.parametrize("incomplete", [False, True])
def test_recheck_distinguishes_complete_absence_from_missing_coverage(tmp_path, incomplete):
    baseline = tmp_path / "baseline.json"
    output = tmp_path / "recheck.json"
    markdown = tmp_path / "recheck.md"
    baseline.write_text(
        json.dumps({"blast_radius": [{"vulnerability_id": "CVE-2025-0001", "package": "example@1.0", "ecosystem": "pypi"}]})
    )

    async def query(packages):
        if incomplete:
            record_coverage_warning({"kind": "remote_lookup_error", "package_count": 1, "reasons": ["timeout"]})
        return {}

    with patch("agent_bom.scan_cache.ScanCache", return_value=MagicMock()), patch("agent_bom.scanners.query_osv_batch", side_effect=query):
        result = CliRunner().invoke(rescan_command, [str(baseline), "--output", str(output), "--md", str(markdown)])
    assert result.exit_code == (2 if incomplete else 0)
    payload = json.loads(output.read_text())
    assert payload["type"] == "advisory_recheck"
    assert payload["remediation_verified"] is False
    assert payload["summary"]["no_longer_reported"] == (0 if incomplete else 1)
    assert payload["summary"]["unverified"] == (1 if incomplete else 0)
    assert "Resolved" not in result.output
    assert "baseline package versions" in result.output.lower()
    assert "Remediation Verification" not in markdown.read_text()


def test_new_advisories_also_fail_the_recheck_gate(tmp_path):
    from agent_bom.models import Severity, Vulnerability

    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"blast_radius": [{"vulnerability_id": "CVE-OLD", "package": "example@1.0", "ecosystem": "pypi"}]}))
    with (
        patch("agent_bom.scan_cache.ScanCache", return_value=MagicMock()),
        patch("agent_bom.scanners.query_osv_batch", return_value={"pypi:example@1.0": [{}]}),
        patch(
            "agent_bom.scanners.build_vulnerabilities", return_value=[Vulnerability(id="CVE-NEW", severity=Severity.HIGH, summary="New")]
        ),
    ):
        result = CliRunner().invoke(rescan_command, [str(baseline)])
    assert result.exit_code == 1
    assert "severity: high" in result.output


@pytest.mark.parametrize("failure", ["offline", "exception", "invalid_response", "cache"])
def test_unavailable_fresh_lookup_never_produces_a_clean_receipt(tmp_path, failure):
    from agent_bom.scanners.state import _bump_scan_perf

    baseline, output = tmp_path / "baseline.json", tmp_path / "recheck.json"
    baseline.write_text(json.dumps({"blast_radius": [{"vulnerability_id": "CVE-OLD", "package": "example@1.0", "ecosystem": "pypi"}]}))

    async def query(packages):
        if failure == "offline":
            _bump_scan_perf("offline_skips", 1)
        if failure == "exception":
            raise RuntimeError("upstream private detail")
        return {"pypi:example@1.0": None} if failure == "invalid_response" else {}

    cache = MagicMock()
    if failure == "cache":
        cache.evict_many.side_effect = OSError("cache private detail")
    with patch("agent_bom.scan_cache.ScanCache", return_value=cache), patch("agent_bom.scanners.query_osv_batch", side_effect=query):
        result = CliRunner().invoke(rescan_command, [str(baseline), "-o", str(output)])
    assert result.exit_code == 2
    payload = json.loads(output.read_text())
    assert payload["summary"]["no_longer_reported"] == 0
    assert payload["summary"]["unverified"] == 1
    assert "private detail" not in result.output
