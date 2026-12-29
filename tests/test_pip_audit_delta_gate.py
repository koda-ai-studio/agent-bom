from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "pip_audit_delta_gate.py"
SPEC = importlib.util.spec_from_file_location("pip_audit_delta_gate", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
gate = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gate
SPEC.loader.exec_module(gate)


def _audit(*dependencies: dict[str, object]) -> dict[str, object]:
    return {"dependencies": list(dependencies)}


def _dependency(
    name: str = "starlette",
    version: str = "1.0.0",
    vuln_id: str = "PYSEC-2026-161",
    *,
    fix_versions: list[str] | None = None,
    severity: str | None = None,
) -> dict[str, object]:
    vuln: dict[str, object] = {"id": vuln_id}
    if fix_versions is not None:
        vuln["fix_versions"] = fix_versions
    if severity is not None:
        vuln["severity"] = severity
    return {"name": name, "version": version, "vulns": [vuln]}


def _write_json(path: Path, data: dict[str, object]) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_delta_gate_allows_findings_already_present_on_base(tmp_path: Path) -> None:
    current = tmp_path / "current.json"
    base = tmp_path / "base.json"
    finding = _dependency(fix_versions=["1.0.1"])
    _write_json(current, _audit(finding))
    _write_json(base, _audit(finding))

    assert gate.main(["--mode", "delta", "--current", str(current), "--base", str(base)]) == 0


def test_delta_gate_blocks_new_fixable_findings(tmp_path: Path) -> None:
    current = tmp_path / "current.json"
    base = tmp_path / "base.json"
    _write_json(current, _audit(_dependency(fix_versions=["1.0.1"])))
    _write_json(base, _audit({"name": "clean", "version": "1", "vulns": []}))

    assert gate.main(["--mode", "delta", "--current", str(current), "--base", str(base)]) == 1


def test_strict_gate_blocks_existing_actionable_findings(tmp_path: Path) -> None:
    current = tmp_path / "current.json"
    _write_json(current, _audit(_dependency(fix_versions=["1.0.1"])))

    assert gate.main(["--mode", "strict", "--current", str(current)]) == 1


def test_high_severity_without_fix_is_actionable() -> None:
    findings = gate.actionable_findings(_audit(_dependency(severity="HIGH")))

    assert len(findings) == 1
    assert findings[0].severe is True


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"dependencies": None},
        {"dependencies": [{"name": "missing"}]},
        {"dependencies": []},
        {"dependencies": [{"name": "local", "skip_reason": "local"}]},
    ],
)
def test_an_unmeasured_report_cannot_pass_as_clean(tmp_path: Path, payload) -> None:
    report = tmp_path / "audit.json"
    _write_json(report, payload)
    with pytest.raises(SystemExit, match="dependencies"):
        gate.load_audit(report)


@pytest.mark.skipif(not shutil.which("bash"), reason="Ubuntu workflow")
@pytest.mark.parametrize(
    ("mode", "sources", "success"),
    [("silent", "osv pypi", False), ("fallback", "osv pypi", True), ("finding", "osv", True), ("error", "osv", False)],
)
def test_current_audit_requires_fresh_scanner_output(tmp_path: Path, mode: str, sources: str, success: bool) -> None:
    root = MODULE_PATH.parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/pr-security-gate.yml").read_text())
    steps = workflow["jobs"]["pip-audit-pr"]["steps"]
    command = next(step["run"] for step in steps if step.get("name") == "Run pip-audit on current checkout")
    base = next(step["run"] for step in steps if step.get("name") == "Run pip-audit on PR base for delta comparison")
    assert "scripts/ci_pip_audit.sh" in command and "scripts/ci_pip_audit.sh" in base
    stub = """
    uv() {
      if [[ $1 == sync ]]; then return 0; fi
      while [[ $1 != -s ]]; do shift; done
      echo "$2" >> sources
      if [[ $mode == error || $mode == finding || ($mode == fallback && $2 == pypi) ]]; then
        cp fixture.json "${!#}"
        if [[ $mode == error ]]; then return 2; fi
        return 1
      fi
      return 0
    }
    export -f uv
    export mode=$1
    """
    report = tmp_path / "audit.json"
    _write_json(report, {"stale": True})
    _write_json(tmp_path / "fixture.json", _audit(_dependency()))
    (tmp_path / "scripts").symlink_to(root / "scripts", target_is_directory=True)
    run = subprocess.run(["bash", "-eu", "-c", stub + command, "test", mode], cwd=tmp_path, timeout=10, check=False)
    assert (run.returncode == 0) is success
    assert (tmp_path / "sources").read_text().split() == sources.split()
    if success:
        assert gate.load_audit(report) == _audit(_dependency())
