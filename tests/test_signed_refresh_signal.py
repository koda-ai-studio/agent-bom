"""The public-repo refresh signal cannot write or sign PR content."""

import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def test_refresh_signal_is_unprivileged_and_handles_both_event_orders():
    text = (WORKFLOWS / "request-signed-refresh.yml").read_text()
    workflow = yaml.load(text, Loader=yaml.BaseLoader)
    assert workflow["on"] == {
        "pull_request": {"branches": ["main"], "types": ["auto_merge_enabled", "synchronize"]},
        "pull_request_review": {"types": ["submitted"]},
    }
    assert workflow["permissions"] == {}
    job = workflow["jobs"]["signal"]
    assert "github.event.sender.type == 'User'" in job["if"]
    assert "permissions" not in job
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]
    assert "github.event.review.state == 'approved'" in job["if"]
    assert "github.event.action == 'auto_merge_enabled'" in job["if"]
    assert "github.event.action == 'synchronize'" in job["if"]
    assert "secrets." not in text and "checkout" not in text and "uses:" not in text
    assert "${{" not in job["steps"][0]["run"]


def test_completed_signal_can_only_wake_trusted_refresh_for_one_related_pr():
    workflow = yaml.load((WORKFLOWS / "auto-retrigger-stranded.yml").read_text(), Loader=yaml.BaseLoader)
    assert workflow["on"]["workflow_run"] == {"workflows": ["Request signed refresh"], "types": ["completed"]}
    job = workflow["jobs"]["refresh"]
    for guard in (
        "github.ref == 'refs/heads/main'",
        "github.event.workflow_run.conclusion == 'success'",
        "github.event.workflow_run.head_repository.full_name == github.repository",
        "github.event.workflow_run.pull_requests[0].number > 0",
        "!github.event.workflow_run.pull_requests[1]",
    ):
        assert guard in job["if"]
    assert "github.event_name != 'workflow_run'" in workflow["jobs"]["scan"]["if"]
    checkout, _, sign = job["steps"]
    assert "ref" not in checkout["with"]
    assert "github.event.workflow_run.pull_requests[0].number" in sign["env"]["PR_NUMBER"]
    assert "github.event_name == 'workflow_run'" in sign["env"]["MIN_AGE_MINUTES"]
    assert sign["env"]["REFRESH_REPAIR_AUTHOR_ID"] == "${{ vars.REFRESH_REPAIR_AUTHOR_ID }}"
    assert sign["env"]["REFRESH_ONLY"] == "true"


def test_targeted_workflow_plan_includes_both_recovery_contracts():
    from scripts.pytest_ci_plan import select_targeted_tests

    selected = select_targeted_tests(changed_files=[Path(".github/workflows/auto-retrigger-stranded.yml")], root=WORKFLOWS.parents[1])
    assert {"test_graph_pr_browser_gate.py", "test_signed_refresh_signal.py"} <= {item.name for item in selected}


def test_federation_setup_lists_only_trusted_refresh_events():
    workflow = yaml.load((WORKFLOWS / "auto-retrigger-stranded.yml").read_text(), Loader=yaml.BaseLoader)
    runbook = (WORKFLOWS.parents[1] / "docs/operations/CI_RUNBOOK.md").read_text()
    policy = runbook.split("In the App's **Workload federation** settings", 1)[1].split("The action requests", 1)[0]
    events = set(re.findall(r"`([^`]+)`", policy.split("selected", 1)[1]))
    assert events == set(workflow["on"]) == {"push", "schedule", "workflow_dispatch", "workflow_run"}


def test_refresh_script_selects_live_git_and_workflow_contracts():
    from scripts.pytest_ci_plan import select_targeted_tests

    for path in (
        "scripts/refresh_ready_prs.sh",
        ".github/workflows/request-signed-refresh.yml",
        ".github/workflows/auto-retrigger-stranded.yml",
    ):
        selected = select_targeted_tests(changed_files=[Path(path)], root=WORKFLOWS.parents[1])
        assert {"test_refresh_ready_prs.py", "test_signed_refresh_signal.py"} <= {item.name for item in selected}
