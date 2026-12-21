"""Run the trusted workflow script against synthetic GitHub API responses."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(".github/workflows/commit-signing.yml")
HEAD = "a" * 40
TRAILER = "Signed-off-by: Example Author <author@example.org>"


def _commit(sha=HEAD, *, verified=True, message="Subject\n\n" + TRAILER):
    return {
        "sha": sha,
        "commit": {
            "verification": {"verified": verified, "reason": "valid" if verified else "unsigned"},
            "author": {"name": "Example Author", "email": "author@example.org"},
            "message": message,
        },
    }


def _workflow():
    return yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)


def _run(commits, *, count=None, current=HEAD, outage=False):
    script = _workflow()["jobs"]["signing"]["steps"][0]["with"]["script"]
    event = {"number": 42, "head": {"sha": HEAD}, "base": {"sha": "b" * 40}, "commits": len(commits) if count is None else count}
    fixture = json.dumps({"event": event, "commits": commits, "current": current, "outage": outage})
    harness = """
const {event, commits, current, outage} = JSON.parse(require("fs").readFileSync(0, "utf8"));
const context = {repo: {owner:"example",repo:"test"}, payload:{pull_request:event}, runId:5};
const statuses = [], errors = [];
const core = {setFailed: s => errors.push(s), error: s => errors.push(s)};
const github = {
  rest: {
    repos: {createCommitStatus: async s => statuses.push(s)},
    pulls: {listCommits: "list", get: async () => ({data:{...event,head:{sha:current}}})}
  },
  paginate: async (method, args) => {
    if (outage) throw Error("private diagnostics");
    if (method !== "list" || args.pull_number !== 42 || args.per_page !== 100) throw Error();
    return commits;
  }
};
(async () => {
"""
    result = subprocess.run(
        ["node", "-e", harness + script + "\n})().then(() => console.log(JSON.stringify({statuses, errors})));"],
        input=fixture,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    assert "private diagnostics" not in result.stdout
    assert "author@example.org" not in result.stdout
    output = json.loads(result.stdout)
    assert all(status["sha"] == HEAD for status in output["statuses"])
    return output["statuses"][-1]["state"], " ".join(output["errors"])


def test_trusted_trigger_and_template():
    workflow = _workflow()
    assert set(workflow["on"]["pull_request_target"]["types"]) >= {"opened", "reopened", "synchronize", "ready_for_review"}
    assert workflow["permissions"] == {"pull-requests": "read", "statuses": "write"}
    assert len(workflow["jobs"]["signing"]["steps"]) == 1
    assert "actions/checkout" not in WORKFLOW.read_text()
    template = Path(".github/PULL_REQUEST_TEMPLATE.md").read_text()
    assert "Signed-off-by" in template and "Verified" in template and "git commit -s -S" in template


def test_signed_and_signed_off():
    assert _run([_commit()]) == ("success", "")


def test_committer_can_sign_off_with_other_trailers_present():
    item = _commit(message="Subject\n\nReviewed-by: Reviewer <review@example.org>\n" + TRAILER)
    item["commit"]["committer"] = item["commit"].pop("author")
    assert _run([item]) == ("success", "")


def test_same_name_with_wrong_email_requires_updated_trailer():
    stale = TRAILER.replace("author@", "old@")
    assert _run([_commit(message=f"Subject\n\n{stale}")])[0] == "failure"
    assert _run([_commit(message=f"Subject\n\n{stale}\n{TRAILER}")])[0] == "success"


def test_inspects_earlier_commits_and_later_pages():
    commits = [_commit(f"{i:040x}", verified=i != 0) for i in range(101)]
    commits[100]["commit"]["message"] = "Missing trailer"
    state, errors = _run([*commits, _commit()])
    assert state == "failure"
    assert errors.count(" needs ") == 2 and "Signed-off-by" in errors and "signature" in errors


@pytest.mark.parametrize(
    "message",
    [TRAILER, f"Subject\n\n{TRAILER}\n\nMore body", "Subject\n\nSigned-off-by: Other <other@example.org>", "Subject\n\nSigned-off-by:"],
)
def test_rejects_missing_or_unrelated_trailers(message):
    assert _run([_commit(message=message)])[0] == "failure"


@pytest.mark.parametrize("options", [{"count": 2}, {"count": 251}, {"current": "c" * 40}, {"outage": True}])
def test_incomplete_or_stale_data_never_passes(options):
    assert _run([_commit()], **options)[0] == "error"


def test_reject_duplicate_commits_and_missing_verification():
    assert _run([_commit(), _commit()])[0] == "error"
    commit = _commit()
    del commit["commit"]["verification"]
    assert _run([commit])[0] == "failure"
