"""A stale auto-merge request may wake trusted main, never run branch code."""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


@pytest.mark.parametrize("missing", ["0", "1", "bad"])
def test_signed_refresh_signal_only_dispatches_for_missing_main(missing, tmp_path):
    text = (WORKFLOWS / "request-signed-refresh.yml").read_text()
    workflow = yaml.load(text, Loader=yaml.BaseLoader)
    assert workflow["on"] == {"pull_request_target": {"branches": ["main"], "types": ["auto_merge_enabled"]}}
    job = workflow["jobs"]["signal"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]
    assert job["permissions"] == {"contents": "read", "actions": "write"}
    assert "secrets." not in text and "checkout" not in text
    (step,) = job["steps"]
    assert "${{" not in step["run"]
    stub = """
gh() {
  case "$1" in
    api) echo "$MISSING" ;;
    workflow) echo "$*" ;;
    *) exit 2 ;;
  esac
}
sleep() { :; }
"""
    result = subprocess.run(
        ["bash", "-c", stub + step["run"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={**os.environ, "HEAD_SHA": "1" * 40, "BASE_SHA": "2" * 40, "PR_NUMBER": "42", "MISSING": missing, "GH_REPO": "org/project"},
    )
    assert (result.returncode == 0) == (missing != "bad")
    if missing == "1":
        assert (
            result.stdout.strip()
            == "workflow run auto-retrigger-stranded.yml --ref main -f pr_number=42 -f min_age_minutes=0 -f refresh_only=true"
        )
    else:
        assert not result.stdout.strip()
