"""Run the read-only workflow script against synthetic GitHub API responses."""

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


def _run(commits, *, count=None, current=HEAD, outage=False, queue=None, group_head="d" * 40, runner_sha=None, opted_in=False, waits=False):
    script = _workflow()["jobs"]["signing"]["steps"][0]["with"]["script"]
    event = {"number": 42, "head": {"sha": HEAD}, "base": {"sha": "b" * 40}, "commits": len(commits) if count is None else count}
    event["head"]["ref"] = "feature"
    event["base"]["ref"] = "main"
    fixture = json.dumps(
        dict(
            event=event,
            commits=commits,
            current=current,
            outage=outage,
            queue=queue,
            group_head=group_head,
            runner_sha=runner_sha,
            opted_in=opted_in,
        )
    )
    harness = """
const input = require("fs").readFileSync(0, "utf8");
const {event, commits, current, outage, queue, group_head, runner_sha} = JSON.parse(input);
process.env.REPAIR_WINDOW = String(JSON.parse(input).opted_in);
const delays = [];
const setTimeout = (done, ms) => { delays.push(ms); done(); };
const group = {head_sha:group_head,base_ref:"refs/heads/main",base_sha:event.base.sha};
const payload = queue ? {merge_group:group} : {pull_request:event};
const context = {repo: {owner:"example",repo:"test"}, payload, runId:5, sha:runner_sha || group_head};
const failures = [], errors = [], info = [];
const core = {setFailed: s => failures.push(s), error: s => errors.push(s), info: s => info.push(s)};
const github = {
  graphql: async (query, params) => {
    if (outage || params.branch !== "main" || !query.includes("headCommit")) throw Error("private diagnostics");
    return {repository:{mergeQueue:{entries:{nodes:queue}}}};
  },
  rest: {
    pulls: {listCommits: "list", get: async args => {
      const number = args.pull_number;
      const sha = queue ? current[number] : current;
      return {data:{...event,number,commits:queue ? commits[number].length : event.commits,head:{sha}}};
    }}
  },
  paginate: async (method, args) => {
    if (outage) throw Error("private diagnostics");
    if (method !== "list" || (!queue && args.pull_number !== 42) || args.per_page !== 100) throw Error();
    return queue ? commits[args.pull_number] : commits;
  }
};
(async () => {
"""
    result = subprocess.run(
        ["node", "-e", harness + script + "\n})().then(() => console.log(JSON.stringify({failures, errors, info, delays})));"],
        input=fixture,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    assert "private diagnostics" not in result.stdout
    assert "author@example.org" not in result.stdout
    output = json.loads(result.stdout)
    assert output["delays"] == ([120_000] if waits else [])
    if output["failures"]:
        return ("failure" if output["errors"] else "error"), " ".join(output["errors"] + output["failures"])
    assert not output["errors"]
    assert any("Verified" in message for message in output["info"])
    return "success", ""


def test_trusted_trigger_and_template():
    workflow = _workflow()
    assert set(workflow["on"]) == {"pull_request", "merge_group"}
    assert set(workflow["on"]["pull_request"]["types"]) >= {"opened", "reopened", "synchronize", "ready_for_review"}
    assert workflow["on"]["merge_group"] == {"types": ["checks_requested"]}
    assert workflow["permissions"] == {"pull-requests": "read", "contents": "read"}
    assert workflow["jobs"]["signing"]["name"] == "Commit signatures and DCO"
    assert "if" not in workflow["jobs"]["signing"]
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


def _entry(position, source, generated, base="b" * 40):
    return {
        "position": position,
        "headCommit": {"oid": generated},
        "baseCommit": {"oid": base},
        "pullRequest": {"number": 40 + position, "headRefOid": source, "baseRefOid": "b" * 40, "baseRefName": "main"},
    }


def _queue():
    return [_entry(1, HEAD, "c" * 40), _entry(2, "e" * 40, "d" * 40, "c" * 40), {"position": 3, "headCommit": None}]


def test_queue_checks_original_commits_up_to_group_head_only():
    heads = {41: HEAD, 42: "e" * 40}
    commits = {number: [_commit(sha)] for number, sha in heads.items()}
    assert _run(commits, current=heads, queue=_queue()) == ("success", "")
    for number in heads:
        bad = {**commits, number: [_commit(heads[number], message="Missing DCO", verified=False)]}
        state, errors = _run(bad, current=heads, queue=_queue())
        assert state == "failure" and "Signed-off-by" in errors and "signature" in errors


@pytest.mark.parametrize("problem", ["empty", "unknown", "gap", "changed", "outage", "wrong_base", "duplicate"])
def test_queue_cannot_pass_without_exact_membership(problem):
    heads = {41: HEAD, 42: "e" * 40}
    commits = {number: [_commit(sha)] for number, sha in heads.items()}
    queue = _queue()
    if problem == "empty":
        queue = []
    elif problem == "unknown":
        queue[1]["headCommit"] = None
    elif problem == "gap":
        queue.pop(0)
    elif problem == "changed":
        heads[42] = "f" * 40
        commits[42] = [_commit(heads[42])]
    elif problem == "wrong_base":
        queue[1]["pullRequest"]["baseRefName"] = "other"
    elif problem == "duplicate":
        queue.append(queue[1])
    state, _ = _run(commits, current=heads, queue=queue, outage=problem == "outage")
    assert state == "error"


def test_queue_rejects_mismatched_runner_sha():
    heads = {41: HEAD, 42: "e" * 40}
    commits = {number: [_commit(sha)] for number, sha in heads.items()}
    assert _run(commits, current=heads, queue=_queue(), runner_sha="f" * 40)[0] == "error"


@pytest.mark.parametrize("workflow", ["mcp-registry-sync", "uv-lock-upgrade", "dependabot-ui-lockfile-normalize"])
def test_automated_pr_commits_include_signature_and_dco(workflow):
    config = yaml.load((WORKFLOW.parent / f"{workflow}.yml").read_text(), Loader=yaml.BaseLoader)
    scripts = (step.get("run", "") for job in config["jobs"].values() for step in job["steps"])
    commits = [line.split() for script in scripts for line in script.splitlines() if line.strip().startswith("git commit ")]
    assert len(commits) == 1
    assert {"-S", "--signoff"} <= set(commits[0])


def test_only_verified_web_tip_can_wait_and_it_still_fails_without_replacement():
    update = _commit(message="Merge branch 'main' into feature")
    update["committer"] = {"login": "web-flow"}
    update["parents"] = [{"sha": "c" * 40}, {"sha": "b" * 40}]
    assert _run([_commit("c" * 40), update], opted_in=True, waits=True)[0] == "failure"
    assert _run([update])[0] == "failure"
    for other in (
        {**update, "committer": {"login": "user"}},
        {**update, "parents": []},
        {**update, "commit": {**update["commit"], "verification": {"verified": False}}},
        {**update, "commit": {**update["commit"], "message": "Edited"}},
    ):
        assert _run([other], opted_in=True)[0] == "failure"
    assert _run([_commit("c" * 40, message="Missing DCO"), update], opted_in=True)[0] == "failure"
    assert _run([_commit()], opted_in=True)[0] == "success"
    heads = {41: HEAD, 42: "e" * 40}
    assert _run({41: [update], 42: [_commit(heads[42])]}, current=heads, queue=_queue(), opted_in=True)[0] == "failure"


def test_replacement_supersedes_only_the_same_pr():
    workflow = _workflow()
    concurrency = workflow["concurrency"]
    assert "github.event.pull_request.number" in concurrency["group"]
    assert "github.run_id" in concurrency["group"]
    for condition in ("github.event_name == 'pull_request'", "github.run_attempt == 1"):
        assert condition in concurrency["cancel-in-progress"]
    window = workflow["jobs"]["signing"]["steps"][0]["env"]["REPAIR_WINDOW"]
    for condition in (
        "'synchronize'",
        "vars.REFRESH_APP_CLIENT_ID != ''",
        "vars.REFRESH_REPAIR_AUTHOR_ID != ''",
        "github.event.pull_request.user.node_id == vars.REFRESH_REPAIR_AUTHOR_ID",
        "github.event.pull_request.head.repo.full_name == github.repository",
        "github.event.pull_request.base.ref == 'main'",
    ):
        assert condition in window
