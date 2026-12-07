#!/usr/bin/env python3
"""Require exact-commit CI proof and main membership for a release candidate."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote, urlencode

FetchJSON = Callable[[str], Mapping[str, Any]]


class ReleaseProofError(RuntimeError):
    """A release candidate lacks the required source or CI proof."""


def _validate_inputs(repo: str, sha: str, branch: str, workflow: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ReleaseProofError("repository must use the owner/name form")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        raise ReleaseProofError("candidate SHA must be a full 40-character commit SHA")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or branch.startswith("/") or ".." in branch:
        raise ReleaseProofError("branch contains unsupported characters")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", workflow):
        raise ReleaseProofError("workflow must be a workflow filename")


def _fetch_safely(fetch_json: FetchJSON, endpoint: str) -> Mapping[str, Any]:
    try:
        return fetch_json(endpoint)
    except Exception as exc:
        raise ReleaseProofError(f"release proof lookup failed ({type(exc).__name__})") from None


REQUIRED_UI_JOBS = frozenset({"UI Validate", "UI export build", "UI E2E and container smoke"})
# The four-interpreter matrix and coverage floor run inside release.yml on the
# tagged commit (full-correctness.yml), so a main push no longer carries them.
REQUIRED_WORKFLOW_JOBS = {
    "ci.yml": REQUIRED_UI_JOBS | {"Python correctness aggregation"},
    "runtime-acceptance.yml": frozenset({"Gateway ingest and replica reconnect"}),
}
# A main push of a commit the merge queue proved skips the lanes its merge-group
# run passed; those jobs may be proven by that run of the exact same SHA.
MERGE_GROUP_PROOF_WORKFLOWS = frozenset({"ci.yml"})


def _verify_required_jobs(
    repo: str,
    run_id: int,
    sha: str,
    fetch_json: FetchJSON,
    required_jobs: frozenset[str],
    *,
    allow_skipped: bool = False,
) -> set[str]:
    """Require successful workflow jobs from the latest attempt, including later pages.

    With ``allow_skipped``, a required job this run skipped (or never listed)
    is returned instead of failing, for another run to prove; a job that ran
    and did not succeed still fails.
    """
    passed: set[str] = set()
    seen = 0
    for page in range(1, 101):
        payload = _fetch_safely(fetch_json, f"/repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}")
        jobs = payload.get("jobs")
        total = payload.get("total_count")
        if not isinstance(jobs, list) or not isinstance(total, int) or total < 0:
            raise ReleaseProofError("release job proof returned an invalid jobs payload")
        for job in jobs:
            if not isinstance(job, Mapping) or job.get("name") not in required_jobs:
                continue
            if allow_skipped and job.get("head_sha") == sha and job.get("status") == "completed" and job.get("conclusion") == "skipped":
                continue
            if job.get("head_sha") != sha or job.get("status") != "completed" or job.get("conclusion") != "success":
                raise ReleaseProofError(f"release job did not succeed: {job.get('name')}")
            passed.add(job["name"])
        seen += len(jobs)
        if seen >= total:
            break
        if not jobs:
            raise ReleaseProofError("release job proof has incomplete job pagination")
    else:
        raise ReleaseProofError("release job proof exceeded job pagination budget")
    missing = required_jobs - passed
    if missing and not allow_skipped:
        raise ReleaseProofError(f"release job proof missing successful jobs: {', '.join(sorted(missing))}")
    return set(missing)


def _verify_merge_group_jobs(repo: str, workflow: str, sha: str, fetch_json: FetchJSON, required_jobs: frozenset[str]) -> None:
    """Prove jobs a queue-proven push skipped from the successful merge-group run of the exact SHA."""
    query = urlencode({"event": "merge_group", "head_sha": sha, "per_page": 100})
    payload = _fetch_safely(fetch_json, f"/repos/{repo}/actions/workflows/{quote(workflow, safe='')}/runs?{query}")
    runs = payload.get("workflow_runs")
    if not isinstance(runs, list):
        raise ReleaseProofError("release proof lookup returned an invalid workflow-run payload")
    expected_path = f".github/workflows/{workflow}"
    for run in runs:
        if (
            isinstance(run, Mapping)
            and str(run.get("head_sha", "")).lower() == sha
            and run.get("event") == "merge_group"
            and run.get("path") == expected_path
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and isinstance(run.get("id"), int)
        ):
            _verify_required_jobs(repo, run["id"], sha, fetch_json, required_jobs)
            return
    raise ReleaseProofError(f"release job proof missing successful jobs: {', '.join(sorted(required_jobs))}")


def _verify_main_membership(repo: str, sha: str, branch: str, fetch_json: FetchJSON, allow_ancestor: bool) -> None:
    ref_payload = _fetch_safely(fetch_json, f"/repos/{repo}/git/ref/heads/{quote(branch, safe='')}")
    ref_object = ref_payload.get("object")
    main_sha = ref_object.get("sha") if isinstance(ref_object, Mapping) else None
    if isinstance(main_sha, str) and main_sha.lower() == sha:
        return
    if not allow_ancestor:
        raise ReleaseProofError(f"candidate {sha} does not equal current {branch}")
    if not isinstance(main_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", main_sha):
        raise ReleaseProofError("release ancestor proof returned an invalid branch SHA")
    # Compare immutable SHAs, not a moving branch name. Main advancing after a
    # tag does not invalidate that tag's own CI; a divergent commit still fails.
    comparison = _fetch_safely(fetch_json, f"/repos/{repo}/compare/{sha}...{main_sha.lower()}")
    merge_base = comparison.get("merge_base_commit")
    if comparison.get("status") != "ahead" or not isinstance(merge_base, Mapping) or merge_base.get("sha") != sha:
        raise ReleaseProofError(f"candidate {sha} is not a proven ancestor of {branch}")


def verify_release_candidate(
    *,
    repo: str,
    sha: str,
    branch: str = "main",
    workflow: str = "ci.yml",
    fetch_json: FetchJSON,
    allow_main_ancestor: bool = False,
) -> dict[str, str | int]:
    """Return the exact successful CI run or fail closed."""
    _validate_inputs(repo, sha, branch, workflow)
    if workflow not in REQUIRED_WORKFLOW_JOBS:
        raise ReleaseProofError(f"unsupported release proof workflow: {workflow}")
    expected_sha = sha.lower()

    _verify_main_membership(repo, expected_sha, branch, fetch_json, allow_main_ancestor)

    query = urlencode({"branch": branch, "event": "push", "head_sha": expected_sha, "per_page": 100})
    runs_endpoint = f"/repos/{repo}/actions/workflows/{quote(workflow, safe='')}/runs?{query}"
    runs_payload = _fetch_safely(fetch_json, runs_endpoint)
    runs = runs_payload.get("workflow_runs")
    if not isinstance(runs, list):
        raise ReleaseProofError("release proof lookup returned an invalid workflow-run payload")

    expected_path = f".github/workflows/{workflow}"
    for run in runs:
        if not isinstance(run, Mapping):
            continue
        if (
            str(run.get("head_sha", "")).lower() == expected_sha
            and run.get("head_branch") == branch
            and run.get("event") == "push"
            and run.get("path") == expected_path
        ):
            # GitHub returns newest first. A newer incomplete or red run must
            # not borrow proof from an older green execution of the same SHA.
            if run.get("status") != "completed" or run.get("conclusion") != "success":
                break
            run_id = run.get("id")
            run_url = run.get("html_url")
            if isinstance(run_id, int) and isinstance(run_url, str) and run_url.startswith("https://"):
                borrow = workflow in MERGE_GROUP_PROOF_WORKFLOWS
                skipped = _verify_required_jobs(
                    repo, run_id, expected_sha, fetch_json, REQUIRED_WORKFLOW_JOBS[workflow], allow_skipped=borrow
                )
                if skipped:
                    _verify_merge_group_jobs(repo, workflow, expected_sha, fetch_json, frozenset(skipped))
                return {"sha": expected_sha, "run_id": run_id, "run_url": run_url}

    raise ReleaseProofError(f"candidate {expected_sha} has no completed successful main push for {expected_path}")


def _github_fetch(endpoint: str) -> Mapping[str, Any]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request = urllib.request.Request(
            f"https://api.github.com{endpoint}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            payload = json.load(response)
    else:
        result = subprocess.run(
            ["gh", "api", endpoint.removeprefix("/")],
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError("GitHub CLI request failed")
        payload = json.loads(result.stdout)
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub API returned a non-object payload")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="GitHub owner/repository")
    parser.add_argument("--sha", required=True, help="Full release candidate commit SHA")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--workflow", default="ci.yml")
    parser.add_argument(
        "--allow-main-ancestor",
        action="store_true",
        help="Publication only: allow main to advance after tagging; exact-commit CI proof remains required.",
    )
    args = parser.parse_args(argv)
    try:
        proof = verify_release_candidate(
            repo=args.repo,
            sha=args.sha,
            branch=args.branch,
            workflow=args.workflow,
            fetch_json=_github_fetch,
            allow_main_ancestor=args.allow_main_ancestor,
        )
    except ReleaseProofError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"release source proof: OK sha={proof['sha']} run_id={proof['run_id']} run_url={proof['run_url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
