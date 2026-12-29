"""Run the acceptance orchestration with deterministic stand-ins for external tools."""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/runtime-acceptance.yml"

# Both probes must start before the dashboard finishes. Each simulated child
# leaves a receipt even on failure so an early shell exit cannot pass the test.
STUBS = r"""
set -eu
docker() { echo "$*" >> docker.calls; [[ "$FAIL" != image ]]; }
kind() { echo "$*" >> kind.calls; [[ "$FAIL" != cluster || "$1" != create ]]; }
npm() { echo "$*" >> ../npm.calls; }
cp() { :; }
await_file() {
  local tries=0
  until [[ -f "$1" ]]; do
    (( ++tries < 150 )) || return 1
    sleep 0.02
  done
}
npx() {
  if [[ "$FAIL" != image && "$FAIL" != cluster ]]; then
    await_file ../shared
    await_file ../local
  fi
  echo "$*" >> ../playwright
  if [[ "$*" == *--with-deps* ]]; then touch ../fallback; fi
  [[ "$FAIL" != dashboard ]]
}
node() {
  echo probe >> ../launches
  [[ "$FAIL" != launch ]] && [[ "$FAIL" != missing || -f ../fallback ]]
}
python3() {
  local mode=local
  if [[ "$*" == *--shared-delivery* ]]; then mode=shared; fi
  echo "$*" > "$mode"
  await_file playwright
  touch "$mode.done"
  [[ "$FAIL" != "$mode" ]]
}
"""


@pytest.mark.parametrize("failure", ["", "image", "cluster", "dashboard", "shared", "local", "launch", "missing"])
def test_concurrent_runtime_evidence_requires_every_child(tmp_path: Path, failure: str) -> None:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["helm-runtime"]["steps"]
    runs = [s["run"] for s in steps if "check_runtime_reconnect.py" in s.get("run", "")]
    assert len(runs) == 1
    (tmp_path / "ui").mkdir()
    (tmp_path / "scripts").mkdir()
    helper = ROOT / "scripts/ci_chromium.sh"
    (tmp_path / "scripts/ci_chromium.sh").symlink_to(helper)
    result = subprocess.run(
        ["bash", "-c", STUBS + runs[0]],
        cwd=tmp_path,
        env={**os.environ, "FAIL": failure, "RUNNER_TEMP": str(tmp_path), "GITHUB_WORKSPACE": str(tmp_path)},
        timeout=10,
        check=False,
    )
    assert (result.returncode == 0) == (failure in {"", "missing"})
    assert (tmp_path / "playwright").exists()
    if failure in {"cluster", "image"}:
        assert not (tmp_path / "shared").exists() and not (tmp_path / "local").exists()
        return
    (status,) = tmp_path.glob("acceptance.*/ui")
    assert status.read_text().strip() == ("1" if failure in {"dashboard", "launch"} else "0")
    assert f"--ui-status {status}" in (tmp_path / "local").read_text()
    assert all((tmp_path / f"{mode}.done").is_file() for mode in ("local", "shared"))
    assert "--ui-root" in (tmp_path / "local").read_text()
    assert "--shared-delivery" in (tmp_path / "shared").read_text()
    installs = ["playwright install chromium --only-shell"]
    if failure in {"launch", "missing"}:
        installs.append("playwright install --with-deps chromium --only-shell")
    assert (tmp_path / "playwright").read_text().splitlines() == installs
    if failure != "dashboard":
        assert (tmp_path / "launches").read_text().splitlines() == ["probe"] * len(installs)
    assert (tmp_path / "npm.calls").read_text().splitlines() == ["ci", "run verify:toolchain", "run build"]
    assert any(step.get("if") == "always()" and "kind delete cluster" in step["run"] for step in steps)


def test_dashboard_gate_fails_closed(tmp_path: Path) -> None:
    from scripts.demo.check_runtime_reconnect import wait_for_dashboard

    result = tmp_path / "ui"
    with pytest.raises(TimeoutError):
        wait_for_dashboard(result, timeout=0)
    for failed in ("1", "", "invalid"):
        result.write_text(failed)
        with pytest.raises(RuntimeError):
            wait_for_dashboard(result)
    result.write_text("0\n")
    wait_for_dashboard(result)


@pytest.mark.parametrize("failure", ["", "delete", "restart", "status"])
def test_both_restarts_complete_before_readiness_checks(failure: str) -> None:
    from threading import Barrier

    from scripts.demo.check_runtime_reconnect import restart_replicas

    overlap = Barrier(2)
    finished = set()
    ready = set()

    def command(args):
        assert args[:3] == ["kubectl", "-n", "proof"]
        operation = args[4] if args[3] == "rollout" else args[3]
        if operation == "status":
            assert finished == {"restart", "delete"}
            ready.add(args[5])
        else:
            if operation == "delete":
                assert args[4:] == ["pod", "reader", "--wait=true"]
            else:
                assert args[5] == "deployment/agent-bom-gateway"
            overlap.wait(timeout=3)
            finished.add(operation)
        if operation == failure:
            raise RuntimeError(operation)

    if failure:
        with pytest.raises(RuntimeError, match=failure):
            restart_replicas(command, ["kubectl", "-n", "proof"], "reader")
    else:
        restart_replicas(command, ["kubectl", "-n", "proof"], "reader")
        assert ready == {"deployment/agent-bom-api", "deployment/agent-bom-gateway"}
    assert finished == {"restart", "delete"}
