"""Keep browser coverage exhaustive and isolate timing without a duplicate job."""

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _step():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    assert "ui-e2e-smoke" not in workflow["jobs"]
    job = workflow["jobs"]["ui-e2e-shard"]
    step = next(step for step in job["steps"] if step.get("name") == "UI E2E")
    assert not step.get("continue-on-error", False)
    assert "--grep" not in step["run"] and "--pass-with-no-tests" not in step["run"]
    return step["run"]


@pytest.mark.parametrize("failure", ["none", "plan", "empty", "paint", "suite"])
def test_full_shard_runs_each_location_once_and_propagates_failure(tmp_path: Path, failure: str) -> None:
    # Run the actual workflow command with the browser and planner replaced by recorders.
    command = _step().replace("${{ matrix.shard }}", "2")
    (tmp_path / "ui").mkdir()
    lines = [
        "e2e/graph-paint-budget.spec.ts:12",
        "e2e/route-catalog-smoke.spec.ts:15",
        "e2e/lineage-graph-readability.spec.ts:7",
        "e2e/graph-paint-budget.spec.ts:90",
    ]
    stub = """
set -eo pipefail
node() {
  if [[ "$2" == --check ]]; then [[ "$FAIL" != plan ]]; return; fi
  if [[ "$2" == --shard ]]; then
    if [[ "$FAIL" != empty ]]; then printf '%s\\n' "$LOCATIONS_FIXTURE"; fi
    return 0
  fi
  [[ "$1" == ../scripts/ui-shard-watchdog.cjs ]] || exit 1
  shift
  printf 'shard %s\\n' "$*"
  [[ "$FAIL" != suite ]]
}
npm() {
  printf 'isolated %s\\n' "$*"
  [[ "$FAIL" != paint ]]
}
"""
    proc = subprocess.run(
        ["bash", "-c", stub + command],
        cwd=tmp_path,
        env={"RUNNER_TEMP": str(tmp_path), "FAIL": failure, "LOCATIONS_FIXTURE": "\n".join(lines)},
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert (proc.returncode == 0) == (failure == "none"), proc.stderr
    if failure == "none":
        assert proc.stdout.splitlines() == [
            f"isolated run test:e2e -- --workers=1 {lines[0]} {lines[3]}",
            f"shard {lines[1]} {lines[2]}",
        ]
    if failure in {"paint", "empty", "plan"}:
        assert "shard " not in proc.stdout


def test_recovery_does_not_execute_pull_request_code_with_automation_credentials() -> None:
    workflow = yaml.load((ROOT / ".github/workflows/auto-retrigger-stranded.yml").read_text(), Loader=yaml.BaseLoader)
    assert set(workflow["on"]) == {"push", "schedule", "workflow_dispatch"}
    assert workflow["on"]["push"]["branches"] == ["main"]
    job = workflow["jobs"]["scan"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert job["steps"][0]["with"]["persist-credentials"] == "false"
