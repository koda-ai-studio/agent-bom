"""Slow checkouts must not substitute an incomplete tree or hide a failed test."""

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
DASHBOARD = ["ui", "ui-unit", "ui-export", "ui-container-smoke"]
SPARSE = ["ui-standalone", "ui-e2e-shard"]


@pytest.mark.parametrize(
    ("workflow", "jobs"),
    [
        ("ci", DASHBOARD + SPARSE + ["test-shard"]),
        ("full-correctness", ["test-main", "test-coverage"]),
        ("runtime-acceptance", ["helm-runtime"]),
        ("codeql", ["analyze-python", "analyze-actions"]),
    ],
)
def test_verified_source_precedes_local_code_and_cannot_mask_failures(workflow, jobs):
    definitions = yaml.safe_load((WORKFLOWS / f"{workflow}.yml").read_text())["jobs"]
    for name in jobs:
        first, recovery, verify, *remaining = definitions[name]["steps"]
        assert first.get("timeout-minutes") == 1, name
        assert first.get("continue-on-error") is True
        assert first["uses"].startswith("actions/checkout@")
        assert "if" not in first and first["id"] == "source"
        assert recovery["if"] == "steps.source.outcome != 'success'"
        assert recovery["uses"] == first["uses"]
        inputs = {"persist-credentials": False}
        if name in SPARSE:
            inputs["sparse-checkout"] = ".github/actions\nscripts\nexamples\nui\n"
        assert recovery["with"] == first["with"] == inputs
        assert "if" not in verify
        assert verify["run"].strip() == 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'
        assert not any(step.get("continue-on-error") for step in (recovery, verify, *remaining))
        assert remaining and "if" not in remaining[0]
