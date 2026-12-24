"""A reduced PR must be narrowly proven and must still pass real tests."""

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "paths,expected",
    [
        (b"README.md\0docs/runbook.md\0site-docs/guide.md\0changelog.d/note.md\0", True),
        (b"", False),
        (b"README.md", False),
        (b"README.md\0src/a.py\0", False),
        (b"docs/file.py\0", False),
        (b"docs/path\nREADME.md\0", False),
        (b"ui/README.md\0", False),
        (b"docs/AGENTS.md\0", False),
        (b".github/workflows/ci.yml\0", False),
        (b"new.md\0", False),
        (b"docs/openapi/v1.json\0", False),
        (b"docs/../src/file.md\0", False),
    ],
)
def test_prose_classifier(paths, expected):
    from scripts.ci_prose_only import prose_only

    assert prose_only(paths) is expected


def test_prose_pr_still_requires_smoke_and_queue_requires_full():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    script = next(step["run"] for step in jobs["changes"]["steps"] if step.get("id") == "classify")
    assert "git diff --no-renames --name-only -z" in script
    assert "ci_prose_only.py" in script
    step = jobs["test-core"]["steps"][0]
    assert "needs.changes.result == 'success'" in step["env"]["PROSE_ONLY"]
    base = {k: "skipped" for k in step["env"] if k.endswith("_RESULT")}
    base.update(PROSE_ONLY="true", POSTGRES_REQUIRED="false", QUEUE_PROVEN="false")
    for event, status in (
        ("pull_request", "skipped"),
        ("pull_request", "success"),
        ("pull_request", "failure"),
        ("merge_group", "success"),
    ):
        result = subprocess.run(
            ["bash", "-c", step["run"]], env=dict(base, EVENT_NAME=event, SMOKE_RESULT=status), capture_output=True, timeout=5
        )
        assert (result.returncode == 0) == (event == "pull_request" and status == "success"), result.stderr
