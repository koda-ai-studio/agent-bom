# CI Runbook

Operational guidance for the agent-bom CI pipeline. Use this when a PR is
stuck, a workflow fails unexpectedly, or you need to retrigger checks.

---

## CI lanes

Product pull requests and all merge groups run the Python 3.13 correctness suite,
split into 18 parallel shards. Both also run five Postgres partitions, graph
and output performance tests, SDK imports, twelve Playwright shards, container
smoke and the musl subset. Postgres partition 0 runs the upgrade paths
and compares their schemas. Partition 1 verifies populated tenant key
upgrades. Every partition migrates its own storage database and runs
its assigned suites serially under the configured database roles.

A pull request can use affected tests and contract smoke when every changed
path is README.md, CONTRIBUTING.md or a conventional Markdown file under
docs/, site-docs/ or changelog.d/. The classifier inspects the proposed
merge against its base and checks both sides of moves. Agent instructions,
empty diffs, missing outputs, other files and failed classification keep full
coverage. Security, signing, lint, package, version, UI validation and both
required summaries still report. The merge queue always runs the full plan.

The PR tests the merge result available at review time. The queue reruns
the checks because the base can move and several PRs can land together.
Compare the failing shard and its random seed on both runs when investigating
a removal. Matching selection cannot prevent timing or order-dependent failures.
Nightly and manual runs retain the interpreter matrix and coverage floor.

### Main pushes reuse the merge-group run

The merge queue pushes to `main` the exact commit its merge-group run tested,
and that run finishes before the push. The `Change Path Classifier` job's last
step, `Find merge-queue proof for this commit`, looks for a completed,
successful `merge_group` run of `ci.yml` with the same SHA and publishes
`queue_proven`. When it is `true`, every lane that merge-group run passed is
skipped on the push, and only the post-merge lanes a merge group never runs
remain: `Docker (multi-arch)` and, on dependency changes, the full musl suite
in four shards. `Python correctness aggregation` and `Test (Python 3.13)` still
report. A lookup failure, an unfinished or failed merge-group run, or a push
that bypassed the queue sets `queue_proven=false`, and the push runs the
merge-group lanes itself (the 18 full 3.13 shards, performance, Postgres, every
UI lane) plus the post-merge lanes. `tests/test_ci_workflow_contract.py` checks
that every merge-group lane carries the guard and that the guard never changes
pull-request, merge-group or nightly routing.

The four-interpreter suite and its combined 3.11 coverage floor live in the
reusable `full-correctness.yml`. `ci.yml` calls it (job `Full matrix`) on the
nightly schedule and on `workflow_dispatch`; `release.yml` calls it on the
tagged commit before anything publishes. To check the matrix before tagging,
dispatch CI on `main` (`gh workflow run ci.yml --ref main`) and wait for it.

Historical queue and push runner minutes, excluding pre-queue PR runs, from the
2026-11-14 runs (merge group `43617011491`, main push `43612663225`):

| | Merge group | Main push | Per merged PR |
|---|---|---|---|
| Before (main push reran every lane plus the matrix) | 126 | 315-471 (338 typical) | about 464 |
| After, queue-proven push | 126 | about 11 (classifier, Docker, aggregators) | about 137 |
| After, queue-proven push with a dependency change | 126 | about 109 (adds the full musl suite) | about 235 |

The matrix runs at most eight jobs at once on the nightly schedule and
16 on manual and release runs. Smaller partitions reduce work per job but
repeat setup. Compare total runner minutes and elapsed time separately.

All lanes live in `ci.yml` unless noted. Python correctness jobs have a
45-minute safety bound (60 for the four-version matrix, whose 3.11 coverage
shard measured 43.7 minutes); it is not a target duration. A timeout remains a failed
gate until a successful replacement run completes; passing sibling jobs does
not establish a green main commit.

Nightly, manual and release runs assign every test module to one of 24
shards for each supported interpreter, using the same exhaustive plan as PRs.
`scripts/ci_pytest_workers.py` sizes pytest-xdist workers per job: every core
of the 4-vCPU, 16 GB hosted runner, capped at three when the selection holds
one of the demo-estate bootstrap modules in its `MEMORY_HEAVY_MODULES` (each
demo-estate worker reaches about 4 GB RSS). This divides work across runners; elapsed time
still depends on queue capacity and the slowest shard.

The planner balances measured per-module seconds from `tests/.ci-durations.json`
(longest module first, onto the least-loaded shard); modules without a
measurement are estimated from their size at the measured seconds per byte.
Refresh the file when shards drift apart, from the `Full correctness
shard (N, Python 3.13)` job logs of one merge-group run (their `-v` output
carries per-line timestamps):

```bash
for job in JOB_ID_0 JOB_ID_1 JOB_ID_2 JOB_ID_3; do
  gh api --allow-escape-sequences repos/OWNER/REPO/actions/jobs/$job/logs > "/tmp/shard-$job.log"
done
uv run python scripts/refresh_ci_durations.py --log /tmp/shard-*.log
```

Without CI logs, run the suite locally with `--junitxml=/tmp/junit.xml` and pass
`--junit /tmp/junit.xml` instead. Tests that only read the seeded demo estate
use `shared_demo_estate_client` (one seed per module); tests that write,
reseed or patch keep the per-test `demo_estate_client`. See
`tests/_demo_estate_fixtures.py`.

Python 3.11 shards upload coverage only after their tests pass. The combined
coverage job requires all 24 shards and enforces the repository-wide 75%
floor. Artifact names include the shard and run attempt, so failed-job retries
retain successful sibling evidence and preserve earlier artifacts. The combiner
selects the latest successful artifact for each shard from this workflow run;
missing, empty, corrupt or unmeasured data fails closed.

To reproduce the coverage gate after downloading this run's artifacts into
`coverage-artifacts/` with their artifact-name directories intact:

```bash
uv run python scripts/combine_ci_coverage.py coverage-artifacts --shards 24 --attempt 1
```

Use the actual run attempt. The command retains the shard databases, writes the
combined `.coverage` file and reports the coverage verdict. Investigate failed
tests or missing artifacts before rerunning only failed jobs; a partial report
cannot satisfy the release gate.

"Merge group" is the queue run of the commit that lands; "Push, proven" is the
main push of that same commit; "Push, unproven" is a main push without a
successful merge-group run of its SHA (an admin merge, a lookup failure).

| Lane | Pull request | Merge group | Push, proven | Push, unproven | Nightly / manual | Release tag |
|---|---|---|---|---|---|---|
| Lint and Type Check (ruff, mypy with main-seeded cache) | yes (required) | yes | no | yes | yes (nightly saves the mypy cache) | - |
| Security Scan (policy gates, bandit, OSV, npm advisories, release call-graph lint) | yes (required) | yes | no | yes | yes | - |
| Build Package (wheel + clean-venv MCP smoke) | yes (required, starts immediately) | yes | no | yes | yes | release build |
| Test (Python 3.13): aggregation of every correctness lane the event runs | yes (required) | yes | yes | yes | yes | - |
| Version Alignment (drift, counts, OpenAPI, schemas) | yes | yes | no | yes | yes | version guard |
| CodeQL (Python excluding `tests/`, Actions) | yes (required) | yes | yes | yes | weekly | - |
| PR Security Gate (pip-audit, self-scan), Dependency Review, Gitleaks | yes | yes | yes (except Dependency Review) | yes (except Dependency Review) | - | self-scan gate |
| UI Validate (lint, vitest, schema drift) + UI export build | yes | yes | no | yes | yes | - |
| Docs Strict, Helm, Compose, Endpoint packaging | yes | yes | no | when their inputs change | yes | docs build |
| Native App image and persistence | yes | yes | no | yes | yes | - |
| Python affected tests (shard N/total): affected selection + contract smoke | no | no | no | no | yes | - |
| Full correctness suite, Python 3.13 in 18 shards | yes | yes | no | yes | no | - |
| Full matrix: Python 3.11/3.12/3.13/3.14 in 24 shards each + combined 3.11 coverage floor (`full-correctness.yml`) | no | no | no | no | yes | yes, before publishing |
| Graph performance, Output scale performance, Extra-gated SDK smoke | yes | yes | no | yes | yes | - |
| Postgres Integration Contract (live RLS, migrations, schema parity) | yes | yes | no | yes | yes | - |
| Test (Alpine/musl, shard N, at most 4 concurrent jobs with 2 workers each for full runs) | subset | subset | full in 24 shards on dependency changes | subset on Python changes; full in 24 shards on dependency changes | full in 24 shards nightly, subset manual | - |
| Docker (multi-arch) + image scans | no | no | yes | yes | nightly only | container gate |
| UI E2E (Playwright in 12 shards, bundle budget) | yes | yes | no | yes | yes | - |
| UI container smoke | yes | yes | no | yes | yes | - |
| Dogfood GitHub Action | yes | yes | no | when action inputs change | yes | - |
| ClusterFuzzLite (`cflite-pr.yml`) | no | - | short batch on parser changes | short batch on parser changes | weekly long batch | - |
| Runtime Helm Acceptance (`runtime-acceptance.yml`) | only gateway/runtime changes | - | every main push | every main push | manual | - |

The UI advisory step reads the committed lockfile without installing packages.
The SDK installation remains because the supply-chain guard builds its output.
Main pushes retain the blocking installed-dependency self-scan in PR Security
Gate; Post-Merge Self-Scan repeats dependency discovery only nightly/on demand
for its SARIF category and automated alerts. Its source scan and SBOM still run
on pushes.

The classifier compares committed TOML for `pyproject.toml` and `uv.lock`.
Only an edit limited to the project's own version can bypass dependency-driven
full-suite/platform selection. Dependency versions, build settings, resolver
metadata, missing revisions and malformed files retain normal routing. Wheel,
version-alignment, selected-domain tests and every-main release proof remain.
The extras audit uses the same comparison and frozen installs; nightly/manual
audits still run every extras group. To roll back routing, revert the workflow
and classifier changes together and obtain fresh main CI proof before release.

The UI standalone job builds and budgets the dashboard once. Product proof
and twelve browser shards consume the immutable artifact ID from that run.
The read-only jobs check the artifact digest, commit and runtime files before
starting a server. Only standalone files and static chunks are staged.
If the one-day artifact expired, rerun the entire workflow for a fresh build.
The static export and container jobs test different deliverables.
The docs demo records canonical routes before filtered asset links. Up to
four browser contexts split those links, then the verifier checks both
themes at both widths and every exported route. An error in any batch
fails the workflow.

Outside the Markdown exception, `UI E2E and container smoke` checks the Playwright shards,
product proof and container smoke. Route, accessibility and graph checks
run in the full browser plan. Each shard runs any assigned graph paint
locations with one worker before starting its other tests. The shard plan
checks that every discovered location has exactly one assignment. An empty
plan fails. Each shard uploads failure diagnostics under
`ui-failure-diagnostics-<run>-<attempt>-shard-N`.

Open the workflow summary for the dashboard and correctness results. Use
the named shard logs for a failure. A queue-proven main push can skip lanes
as described above.

Branch protection stays strict. PR branches must be up to date with `main`.

### Required checks

Required branch-protection contexts for `main`, exactly as GitHub reports
them. Verify live settings after any protection change.

1. `Lint and Type Check`
2. `Build Package`
3. `Security Scan`
4. `Test (Python 3.13)`
5. `Version Alignment`
6. `Analyze (python)`
7. `Analyze (actions)`
8. `Dependency Review`
9. `UI Validate`
10. `UI E2E and container smoke`
11. `Commit signatures and DCO`

Keep the stable aggregation checks required. Matrix job names vary with the
shard count. A missing, failed or cancelled required lane fails its gate.

Why a release is still safe: `release.yml` runs
`scripts/check_release_main_ci.py`, which accepts a tag only when the exact
`main` HEAD has completed, successful **push** runs for both `ci.yml` and
`runtime-acceptance.yml`, including the gateway ingest and replica reconnect
job. Missing or skipped runtime evidence fails closed even when the main
pipeline passes. For `ci.yml`, a required job (the UI lanes and `Python
correctness aggregation`) that a queue-proven push skipped must have passed in
the completed, successful `merge_group` run of the same SHA; a required job
that ran on the push and did not succeed is never excused. A queue-proven push
relies on that merge-group run for the full 3.13 suite and the
performance/Postgres lanes; an unproven push runs them itself, and
`Python correctness aggregation` treats a skipped lane the event requires as a
failure. `Test (Python 3.13)` requires the Docker lane on every main push. The
release then runs the four-interpreter matrix and combined coverage floor
(`full-correctness.yml`) on the tagged commit itself; every job that publishes
or signs needs it, so a red matrix stops the release before anything ships.
Superseded PR runs are cancelled. Main pushes have a separate group per SHA. Nightly and manual runs have separate groups. Cancellation
is not a passing result: the release gate still requires a completed successful
push run on the exact current main SHA. Main path routing compares against the
most recent successful main-push ancestor, including changes from cancelled
runs; unavailable history selects all tracked paths. Let the current run finish
before releasing.
A post-merge regression opens a
`ci-regression` issue through `main-failure-alert.yml`, which watches
`CI/CD Pipeline`, `Runtime Helm Acceptance`, and `ClusterFuzzLite`. Main
pushes and CI's nightly run are separate lanes with separate trackers
(`ci-regression: CI/CD Pipeline failing on main` after three red pushes,
`ci-regression: CI/CD Pipeline nightly failing on main` after two red nights),
because a main push no longer runs the four-interpreter matrix and so cannot
clear a red nightly.

When required main checks fail, freeze further merges and releases. Repair the
failure through a reviewed change and verify that exact merged SHA before
resuming. Do not automatically revert or tag over missing or failing evidence.

---

## Qualification workflow

`.github/workflows/qualification.yml` measures real-world accuracy, performance
and platform behaviour on standard hosted runners, so results do not depend on a
loaded laptop. It never runs per PR: it runs when dispatched, and on pull requests
that change the workflow or `scripts/qualification/`. It uses no repository
secrets; every identity, credential and estate is synthetic and generated per run.

```bash
gh workflow run qualification.yml                                # every lane
gh workflow run qualification.yml -f lanes=accuracy,performance  # no spaces
```

| Lane | What it proves |
| --- | --- |
| `accuracy` | Scans pinned targets (commit or digest; target code is never run) and asserts inventory, severity totals, grade and independently confirmed advisories |
| `performance` | Real API process on SQLite and on a Postgres service: ingest, graph, findings and report timings at fixed estate sizes, then a bulk step toward 1M findings that records the largest size reached and why it stopped |
| `platforms` | Clean source install on Linux, Windows and macOS, then the first-run commands with their output asserted |
| `action` | `action.yml` on a docs-only and a with-packages fixture, with SARIF validated against the 2.1.0 schema |
| `identity` | `deploy/keycloak` with a synthetic realm: API OIDC, browser login, MCP OAuth (including another tenant's token being refused) and SAML |
| `runtime` | Real proxy and gateway processes under real traffic; upstreams record what reached them |
| `deploy` | `compose.yaml`, and Helm on `kind` with the repo's values, asserting health and API reads |

Each lane writes one JSON document per variant under `qualification-results/`,
uploaded as a `qualification-*` artifact, and adds a table to the step summary.
The `report` job combines them. A failing lane means a failed check or a named
product defect: read its `defects` and `checks`, reproduce with the command it
records, and fix the product. Do not weaken the lane.

The `report` job compares timings and memory with
`scripts/qualification/baseline.json`. Refresh it only from a real run, using
`python scripts/qualification/baseline.py --results <downloaded artifacts> --write`
to print the values, and keep its stated source and tolerance accurate.

---

## Documentation-only changes

The main CI workflow runs queue coverage even on documentation-only PRs.
The classifier still identifies documentation inputs for other workflows.
The dependency-focused PR security workflow uses the same classifier. CodeQL
and gitleaks remain independent, always-triggered controls so this optimization
does not weaken branch-protection or secret-scanning behavior.

---

## Inspect current protection first

As verified on October 6, 2026, legacy `main` protection uses
`required_status_checks.strict = true` and these five contexts:
`Lint and Type Check`, `Test (Python 3.13)`, `Build Package`, `Security Scan`,
and `CodeQL`. The branch rules endpoint returned no active ruleset rules.
The October 26 update adds Version Alignment, Dependency Review and UI Validate
while preserving strict protection and provider bindings. These are dated
settings snapshots, not configuration enforced by this file.
Recheck before diagnosing a blocked merge:

```sh
gh api repos/koda-ai-studio/agent-bom/branches/main/protection/required_status_checks \
  --jq '{strict, contexts}'
gh api repos/koda-ai-studio/agent-bom/rules/branches/main --jq '[.[] | .type] | unique'
gh pr view <PR_NUMBER> --json headRefOid,reviewDecision,mergeStateStatus,statusCheckRollup
```

Strict protection requires validation against current main. Review, signature,
missing-context and other rules can also block merging. Do not weaken protection
to compensate for missing CI evidence.

Security changes and large diffs require an independent written review before
merge. The reviewer records the head SHA, material correctness and security
findings, verification considered, and any unresolved risks. A bare approval
does not satisfy this review policy. GitHub's approval count does not validate
the review's contents; the merge operator must check that evidence explicitly.

## Ready PRs blocked behind `main`

### Symptom

A PR is approved, auto-merge is enabled, and all current checks are green, but
GitHub still says **This branch is out-of-date with the base branch** or
**branch update already in progress**. This becomes common when several small
readiness PRs are stacked behind a strict `main` branch protection rule.

### Root cause

If live protection reports `required_status_checks.strict = true`, advancing
`main` can require a refreshed PR head. When a refresh is needed, follow
the signed local-rebase workflow in `AGENTS.md`, revalidate, and push once with
`--force-with-lease`. Let the new head's checks finish.

### Available recovery automation

`.github/workflows/auto-retrigger-stranded.yml` runs on pushes to `main`, on a
15-minute schedule and on manual dispatch from `main`.
Enable auto-merge on an approved branch instead of clicking **Update branch**.
A human branch update, approval or enabling auto-merge wakes an unprivileged
signal. The trusted workflow on main checks the associated PR again. A normal
refresh still requires approval and auto-merge. If the notification lacks a
single associated PR, use the scheduled check or dispatch from main with
the PR number and `refresh_only=true`.

**Update branch** can produce a verified GitHub merge without DCO even with
web sign-off enabled. For an approved same-repository PR, the App can replace
that tip before auto-merge is enabled. It requires GitHub's valid signature,
the exact single-line update message, two matching parents, a second parent
on main and an identical locally reproduced merge tree. The replacement
keeps both parents and all files and carries the automation signer's own
signature and sign-off. Check the new revision and reapprove if required.
If main moved again, a subsequent ordinary refresh handles the remaining commits.

For an opted-in author's verified GitHub update with only a missing sign-off,
the original check waits up to two minutes. A new push supersedes the pending
run and validates every commit again. If no replacement arrives in time,
the original check fails. The merge queue and other signing failures never
wait for repair.

To allow repair before approval for one consenting author, set the repository
variable `REFRESH_REPAIR_AUTHOR_ID` to that user's GitHub node ID (obtain it
with `gh api user --jq .node_id` while signed in as that user). Clear the
variable to disable this exception. It applies only to the trusted refresh
job for PRs awaiting review. The PR author and the verified first parent's
author must both match the configured ID. A request for changes, a queue
entry or a change of authorization during signing prevents publication.
This never approves a PR or refreshes an ordinary unapproved branch.

The workflow never certifies earlier commits. For edited merges, multiple
unsigned updates or missing contributor sign-offs, review the history locally.
Use `scripts/refresh-pr-branch.sh` only for a single reproducible base update
on a clean branch. Signing and DCO remain required on every PR commit.

The main workflow first runs

```sh
scripts/refresh_ready_prs.sh
```

The preferred setup uses a private GitHub App with [workload
federation](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/workload-federation-in-github-apps)
when available. The App authenticates a push. A separate SSH signing identity signs
the merge and supplies the matching DCO trailer.

1. An organization owner creates a private GitHub App with only **Contents**
   read/write and the mandatory metadata read permission. Disable webhooks.
   Install it on this repository only. Do not allow branch protection bypass.
2. In the App's **Workload federation** settings trust only this repository,
   `.github/workflows/auto-retrigger-stranded.yml`, branch `main`, with selected
   events `push`, `schedule`, `workflow_dispatch` and `workflow_run`.
   The action requests a short-lived installation token scoped to this
   repository. The last event handles a successful **Request signed refresh**
   signal for a single same-repository PR. Keep the repository, workflow
   and main branch restrictions in place. Never grant the token to the
   unprivileged signal workflow or authorize all events.
   If token creation returns HTTP 401 only after approval or auto-merge
   enablement, compare the policy's selected events with the failed run.
   A successful main push alone does not exercise the signal event.
3. Register a dedicated SSH **signing** public key on the authorized automation
   account. Set the matching private key as Actions secret
   `AUTOMATION_SSH_SIGNING_KEY` and repository variables `REFRESH_SIGNER_NAME`
   and `REFRESH_SIGNER_EMAIL` to the authorized signer and verified email.
   Confirm the account can make the DCO certification. Set Actions variable
   `REFRESH_APP_CLIENT_ID` to the App client ID last. No App private key or
   personal token is needed in this mode.
4. Dispatch **Auto-Retrigger Stranded PRs** from `main` against an approved,
   behind, same-repository auto-merge PR. Check both parents of the refresh
   commit and the **Commit signatures and DCO** result on its SHA. Reapprove if
   stale reviews were dismissed. Do not use the web **Update branch** button.
5. To roll back, remove `REFRESH_APP_CLIENT_ID` and revoke the federation
   policy. Remove any legacy automation token for dispatch-only operation.

A push to main checks approved PRs immediately. Scheduled recovery waits for
the configured minimum age. Unapproved, cross-repository, draft and queued
heads stay untouched. The refresh computes the merge without checking out PR
files, rechecks approval, queue and both revisions, and leases the push against
the observed head. Missing keys, merge conflicts or a failed signature check
stop publication. A queue transition after the final check can still race a
push. A failed refresh requires inspection before retrying.

Without the App, an existing `AUTOMATION_GITHUB_TOKEN` can still support
legacy refresh and close/reopen recovery. App mode never uses this token.
With neither credential, or for missing workflows after App refresh, use
dispatch-only recovery:

```sh
scripts/dispatch_required_ci.sh <PR_NUMBER>
```

That fallback dispatches the required PR workflows (`ci.yml`,
`pr-security-gate.yml`, and, when needed, `codeql.yml`) through
`workflow_dispatch` for same-repo PR heads that already contain current `main`.
It cannot dispatch Dependency Review, which needs a pull-request event or a
failed-job rerun. Valid skipped UI Validate and Version Alignment checks are
accepted without retriggering. It cannot update stale branches, but it prevents the common "all visible checks
passed, required contexts are still expected" state from wasting a merge cycle.

Manual one-shot refresh:

```sh
PR_NUMBER=<PR_NUMBER> scripts/refresh_ready_prs.sh
```

Dry-run inspection:

```sh
DRY_RUN=true scripts/refresh_ready_prs.sh
```

If the workflow reports "branch update already in progress", leave it alone; the
next scheduled run will verify whether the head advanced and retrigger checks if
needed.

## Stranded PRs (zero check runs on the current head SHA)

### Symptom

A PR sits in `mergeable_state: blocked` with no checks visible in the GitHub
UI. `gh pr view <N> --json statusCheckRollup` returns `[]`. The PR was passing
its required checks before, then someone clicked **Update branch** (or the
`auto-merge` bot did) and the new merge commit has no workflow runs at all.

### Root cause

Inspect the event, token identity, queued runs, and approval state. An empty
check list does not by itself prove that GitHub suppressed an event. Current
GitHub documentation says `GITHUB_TOKEN`-authored `opened`, `synchronize`, and
`reopened` PR events create approval-required runs; ordinary token-authored
pushes do not start push workflows. Dispatch events are explicit exceptions.
A UI branch update is not automatically evidence of a `GITHUB_TOKEN` actor.

See [GitHub's token event behavior](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs).
Check the exact head even when `strict=false`: required contexts still need
valid evidence for that head.

### Fix the stranded PR (one-shot)

```sh
scripts/retrigger_stranded_pr.sh <PR_NUMBER>
```

The script:

1. Resolves the PR's current head SHA.
2. Checks the eight branch-protection contexts listed above against that SHA via
   `repos/.../commits/<sha>/check-runs`.
3. Cancels required-workflow runs for older SHAs on the exact PR branch. If a
   normal cancellation does not finish within a short grace, it uses GitHub's
   force-cancel endpoint; current-head and unrelated runs are never targeted.
4. If any current-head required check is still active, exits without
   retriggering. Downstream jobs such as package build are not created until
   prerequisite jobs finish.
5. If checks are missing or stale after the run is idle, closes the PR and
   immediately reopens it. Use a dedicated App token or PAT for unattended
   recovery; token-authored PR events may otherwise require approval.

The script no-ops when the required check is already present, so it is safe to
run on any PR.

### Recovery timing

Ordinary PR updates start their own checks. The recovery workflow runs
the trusted scripts on `main` only. It checks for missing or stale required
checks after `main` advances, every 15 minutes, and on manual dispatch.
Once this workflow is on the
default branch and a refresh credential is configured, eligible stranded
PRs can recover automatically. The fallback schedule is every 15 minutes and
GitHub may delay it; there is no five-minute recovery guarantee.

When both refresh credentials are absent, the workflow falls back to
`scripts/dispatch_required_ci.sh` and dispatches required workflows for current
same-repo PR heads. This is less powerful than branch refresh, but it is enough
for PRs that are already rebased and only missing required status contexts.

Operator-side troubleshooting if a strand persists past ~10 minutes:

- Did the workflow itself run? `gh run list --workflow=auto-retrigger-stranded.yml --limit 5`
- Check the App client ID, workflow trust and signing identity. Without either
  App or legacy token the workflow can only dispatch missing checks.
- Was the PR younger than `MIN_AGE_MINUTES` (3 min by default)? It's intentionally
  skipped to give the initial `pull_request` workflow a chance to start.
- Did `gh api commits/{sha}/check-runs` return zero, or did branch protection
  change? Keep `REQUIRED_CHECKS` aligned with the protected contexts.

### Merge-queue configuration

A merge queue gates `main` through repository ruleset "main merge queue":
squash merges, all-green grouping, up to three entries built and merged
together, a one-minute wait before a lone entry starts, and a 90-minute check
timeout. A queued PR stays open until its group passes, then merges on its own.
The required contexts are `Lint and Type Check`, `Build Package`,
`Security Scan`, `Test (Python 3.13)`, `Version Alignment`,
`Dependency Review`, `UI Validate`, `UI E2E and container smoke`,
`Analyze (python)`, `Analyze (actions)` and `Commit signatures and DCO`. The code-scanning summary check
(`CodeQL`) is not required: it never reports on a merge group, so it would
hold every entry until the timeout. `ci.yml`, `codeql.yml`, `pr-security-gate.yml` and `dependency-review.yml`
declare `merge_group: types: [checks_requested]`. The queue repeats the PR suite on the merge group.
A main push of the proven commit can reuse those results (see "Main pushes reuse the merge-group run"). `Lint and Type Check`, `Build Package`, `Security Scan`,
`Test (Python 3.13)`, `Version Alignment`, `UI Validate` and the CodeQL
`Analyze` jobs therefore report on a merge group. The queue waits for the
slowest lane behind those checks: the eighteen full shards, the five Postgres
partitions (`Test (Python 3.13)` waits for them through `Python correctness
aggregation`), the twelve UI E2E shards and `UI Validate`, each sized to finish
in about four minutes. Each full shard collects the test root once and keeps
only its modules (`tests/_ci_selection.py`); passing hundreds of module paths
made pytest re-collect the package per path, which cost 90-170 s a shard.

`Dependency Review` (`dependency-review.yml`) also declares `merge_group`.
The review needs one PR's base and head dependency snapshots, which a merge
group does not have, so on a merge group it reports success without calling the
action: every queued PR already passed it on its own `pull_request` run. Its
concurrency group falls back to the ref, so concurrent groups do not cancel each
other. Every required context therefore reports on a merge group.

Keep strict up-to-date protection: it is what makes the PR's sharded suite run
on the commit that lands. Use `scripts/enable_merge_queue.sh --check` for
read-only inspection. Do not configure the shard or full-correctness matrix
job names as separate required contexts: the stable `Test (Python 3.13)`
aggregation already requires all of them. Retain the exact-main release gate.

---

## Other recurring CI gotchas

### `pull_request_target` workflows

Workflows that need write access to the repo from a PR (e.g. the Dependabot
lockfile normalizer) use `pull_request_target` so the `GITHUB_TOKEN` carries
write scopes. Two hard rules apply to anything we add to that family:

1. Never run a script defined inside the PR's working tree (`npm run …`,
   `make …` against PR `Makefile`, `tox` against PR `tox.ini`, etc.). A PR
   can redefine those scripts to exfiltrate the privileged token.
2. Always use `--ignore-scripts` (or the equivalent) on package installers so
   transitive postinstall hooks cannot execute either.

`.github/workflows/dependabot-ui-lockfile-normalize.yml` is the canonical
example: it runs `npm install --package-lock-only --ignore-scripts` directly
instead of `npm run lock:normalize`.

### Required checks renamed

If a workflow job is renamed, its old name stays as a required context until
someone updates the branch protection rule. Symptom: every PR is blocked on a
check name that no longer exists. Fix: Settings → Branches → main protection
rule → re-select required contexts.

### MCP registry sync cannot open its PR

`.github/workflows/mcp-registry-sync.yml` runs every Monday, refreshes
`src/agent_bom/mcp_registry.json`, pushes the single branch
`chore/mcp-registry-sync` (force-with-lease, so there is never more than one)
and opens or updates its pull request with the run's `GITHUB_TOKEN`.

GitHub only lets a workflow token open a PR when **Settings → Actions →
General → Workflow permissions → Allow GitHub Actions to create and approve
pull requests** is enabled. With it off, `gh pr create` fails with
`GitHub Actions is not permitted to create or approve pull requests`.

The workflow reads that setting first (`GET
/repos/{owner}/{repo}/actions/permissions/workflow`,
`can_approve_pull_request_reviews`) and, when PR creation is refused, fails
closed: the branch stays pushed, one tracking issue titled
`MCP registry sync: Actions may not open the weekly pull request` is created
(or updated and commented on every following week) with the diffstat, the
pending counts and the manual command, the step summary repeats it, and the
run ends red with that reason as its `::error`. Symptom of the unfixed state:
a red run each Monday plus that open issue.

Fix once: enable the setting above (it also lets the release workflow's
post-release pin PR open itself, see
[`RELEASE_VERIFICATION.md`](../RELEASE_VERIFICATION.md), "Post-release pin
sync"), then re-run the workflow from the Actions tab or open the PR by hand:

```bash
gh pr create --repo <owner>/<repo> --base main --head chore/mcp-registry-sync \
  --title "chore: sync MCP registry" --body "Weekly registry sync; see the workflow run."
```

Dated `chore/mcp-registry-YYYYMMDD` branches from runs before this fix are
orphans of the refused PR creation: compare them against `main`, merge what is
still wanted through a PR, then delete them.

### Refresh queue shard measurements

Download each completed merge-group job log, then run
`uv run python scripts/refresh_ci_durations.py --log /tmp/job-*.log --output tests/.ci-postgres-durations.json`
for the real Postgres contract jobs. Use the default output and `--merge-existing`
for Python correctness jobs. Each module must occur in only one input log;
retain the source run ID with the change. For multiple independent runs, refresh
from the first run, then use `--max-existing` with each later run's logs to keep
the slower sample per module. Do not pass independent runs together to `--log`:
that adds their times instead of comparing them. A max refresh retains modules
not measured by the later run, and never changes which tests are selected.

Python weights use the per-module maximum from merge-group runs `44926518668`
and `44928011052`, with shard 14 refreshed using `--max-existing` from
run `51984312130`. Postgres weights use the maximum across runs
`51887340895`, `51882298933` and `51884421114`. Refresh Python from
only the main correctness step, excluding shard zero's later isolated timing
gates. These weights estimate work, not guaranteed queue latency. The two
samples prevent one unusually fast fixture setup from hiding an expensive
module; a new real merge-group run is still required to qualify wall time.

UI unit tests run in two independent shards and the required Python context
checks their aggregate result. Browser tests use test-level sharding across
twelve runners. Docs, Compose and Helm checks share the lint runner and retain
their original path conditions. Stranded-PR recovery only cancels superseded
`pull_request` or `merge_group` runs, leaving manual and scheduled runs intact.
