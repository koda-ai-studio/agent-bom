"""Product PRs and merge groups run the same full shards. Nightly retains the interpreter matrix."""

from __future__ import annotations

import itertools
import re
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
FULL_MATRIX_WORKFLOW = ROOT / ".github" / "workflows" / "full-correctness.yml"
RUNBOOK = ROOT / "docs" / "operations" / "CI_RUNBOOK.md"
EVENTS = ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch")
RESULTS = ("success", "failure", "skipped")
FLAGS = ("true", "false", "")
OUTPUTS = (
    "full_python",
    "alpine",
    "alpine_full",
    "alpine_pr",
    "ui",
    "ui_container",
    "postgres",
    "python",
    "endpoint",
    "native_image",
    "queue_proven",
)
AFFECTED_STEP = "Run affected tests and contract smoke"


def _ci() -> dict:
    return yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))


def _python(expression: str) -> str:
    expression = " ".join(str(expression).strip().removeprefix("${{").removesuffix("}}").split())
    expression = expression.replace("!cancelled()", "True").replace("!(", "not (")
    expression = expression.replace("needs.test-main.", "needs.test_main.")
    return expression.replace("&&", " and ").replace("||", " or ")


def _full() -> dict:
    return yaml.safe_load(FULL_MATRIX_WORKFLOW.read_text(encoding="utf-8"))


def _contexts(event: str):
    """Every classifier result/output combination the event can present (``queue_proven`` is set only on push)."""
    for result in RESULTS:
        for values in itertools.product(FLAGS, repeat=2):
            outputs = {name: values[index % 2] for index, name in enumerate(OUTPUTS)}
            if event != "push":
                outputs["queue_proven"] = ""
            yield {
                "github": SimpleNamespace(event_name=event, ref="refs/heads/main"),
                "needs": SimpleNamespace(
                    changes=SimpleNamespace(result=result, outputs=SimpleNamespace(prose_only="", **outputs)),
                    test_main=SimpleNamespace(result="success"),
                ),
            }
    for result in RESULTS:
        for flag in FLAGS:
            yield {
                "github": SimpleNamespace(event_name=event, ref="refs/heads/main"),
                "needs": SimpleNamespace(
                    changes=SimpleNamespace(
                        result=result,
                        outputs=SimpleNamespace(
                            prose_only="", **{**dict.fromkeys(OUTPUTS, flag), **({} if event == "push" else {"queue_proven": ""})}
                        ),
                    ),
                    test_main=SimpleNamespace(result="success"),
                ),
            }


def _runs(job: dict, context: dict) -> bool:
    return bool(eval(_python(job.get("if", "true")), {"__builtins__": {}}, context))


def _step(job: dict, name: str) -> dict:
    return next(step for step in job["steps"] if step.get("name") == name)


def test_product_pull_request_runs_queue_shards_but_not_the_nightly_matrix() -> None:
    jobs = _ci()["jobs"]
    for context in _contexts("pull_request"):
        for name in ("test-shard", "graph-performance", "output-scale-performance", "sdk-import-smoke"):
            assert _runs(jobs[name], context), name
        assert not _runs(jobs["test-main"], context)
        assert not _runs(jobs["test-smoke"], context)


def test_pull_request_never_runs_the_full_musl_suite() -> None:
    alpine = _ci()["jobs"]["test-alpine"]
    matrix = alpine["strategy"]["matrix"]["shard"]
    full = _step(alpine, "Run tests (musl)")["env"]["ALPINE_FULL"]
    for expression in (matrix.split("fromJSON(", 1)[1].rsplit(" && '[", 1)[0], full):
        for context in _contexts("pull_request"):
            assert not eval(_python(expression), {"__builtins__": {}}, context), expression


def test_alpine_matrix_partitions_every_module_once_without_extra_peak_runners() -> None:
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    job = _ci()["jobs"]["test-alpine"]
    strategy = job["strategy"]
    assert strategy["max-parallel"] == 4
    matrix = strategy["matrix"]["shard"]
    full = _step(job, "Run tests (musl)")["env"]["ALPINE_FULL"]
    predicate = full.removeprefix("${{ ").removesuffix(" }}")
    assert matrix == "${{ fromJSON((" + predicate + ") && '" + str(list(range(24))) + "' || '[0]') }}"
    step = _step(job, "Run tests (musl)")
    assert step["env"]["ALPINE_TOTAL"] == "${{ strategy.job-total }}"
    assert 'scripts/ci_pytest_workers.py --distribution "${TESTS[@]}"' in step["run"]
    assert 'mapfile -t TESTS < "$SELECTION"' in step["run"]
    files = discover_test_files(ROOT / "tests")
    partitions = plan_shards(files, total=24, durations=load_durations(DURATIONS_FILE))
    assert len(partitions) == 24 and all(partitions)
    assert sorted(itertools.chain.from_iterable(partitions)) == files


def test_product_pull_request_runs_every_browser_shard() -> None:
    jobs = _ci()["jobs"]
    for context in _contexts("pull_request"):
        assert _runs(jobs["ui-e2e-shard"], context)


def test_affected_selection_stays_available_for_nightly_and_manual_checks() -> None:
    job = _ci()["jobs"]["test-smoke"]
    for event in ("schedule", "workflow_dispatch"):
        assert all(_runs(job, context) for context in _contexts(event)), event
    # Merge groups and main pushes prove the full shards (a queue-proven push reuses them).
    for event in ("pull_request", "merge_group", "push"):
        assert not any(_runs(job, context) for context in _contexts(event)), event


def test_affected_job_is_bounded_and_reports_slow_tests() -> None:
    job = _ci()["jobs"]["test-smoke"]
    shards = job["strategy"]["matrix"]["shard"]
    assert "needs.changes.outputs.affected_shards" in shards
    assert "[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]" in shards
    assert job["name"] == "Python affected tests (shard ${{ matrix.shard }}/${{ strategy.job-total }})"
    assert job["strategy"]["fail-fast"] is False
    assert job["timeout-minutes"] <= 15
    run = _step(job, AFFECTED_STEP)["run"]
    assert 'scripts/pytest_ci_affected.py --root . --include-smoke --correctness "${CHANGED[@]}"' in run
    assert '--total "${{ strategy.job-total }}" --files "${TESTS[@]}"' in run
    assert "--durations=50" in run
    plan = _step(_ci()["jobs"]["changes"], "Plan affected-test shards")["run"]
    assert '--matrix --include-smoke --correctness "${CHANGED[@]}"' in plan
    assert "mapfile -t CHANGED < <(" not in plan + run


def test_full_suite_lanes_report_the_fifty_slowest_tests() -> None:
    jobs = _ci()["jobs"]
    runs = [
        _step(jobs["test-shard"], "Run full correctness shard")["run"],
        _step(_full()["jobs"]["test-main"], "Run full correctness suite")["run"],
        _step(jobs["test-alpine"], "Run tests (musl)")["run"],
    ]
    for run in runs:
        lines = [line for line in run.splitlines() if "uv run pytest" in line]
        assert lines
        assert all("--durations=50" in line for line in lines), lines


def test_merge_groups_and_post_merge_events_keep_full_proof() -> None:
    jobs = _ci()["jobs"]
    assert all(_runs(jobs["test-shard"], context) for context in _contexts("merge_group"))
    post_merge = ("ui-e2e-shard", "graph-performance", "output-scale-performance", "sdk-import-smoke", "postgres-integration")
    for event in ("schedule", "workflow_dispatch"):
        for name in ("test-main", *post_merge):
            assert all(_runs(jobs[name], context) for context in _contexts(event)), (event, name)
    # A main push the queue did not prove runs everything a merge group would; a proven one reuses that run.
    for context in _contexts("push"):
        proven = context["needs"].changes.outputs.queue_proven == "true"
        assert not _runs(jobs["test-main"], context)
        for name in ("test-shard", *post_merge):
            assert _runs(jobs[name], context) is not proven, (name, proven)
    assert _full()["jobs"]["test-main"]["strategy"]["matrix"] == {
        "python-version": ["3.11", "3.12", "3.13", "3.14"],
        "shard": list(range(24)),
    }
    alpine = _step(jobs["test-alpine"], "Run tests (musl)")["env"]["ALPINE_FULL"]
    nightly = {
        "github": SimpleNamespace(event_name="schedule"),
        "needs": SimpleNamespace(changes=SimpleNamespace(outputs=SimpleNamespace(alpine_full=""))),
    }
    assert eval(_python(alpine), {"__builtins__": {}}, nightly)
    push = {
        "github": SimpleNamespace(event_name="push"),
        "needs": SimpleNamespace(changes=SimpleNamespace(outputs=SimpleNamespace(alpine_full="true"))),
    }
    assert eval(_python(alpine), {"__builtins__": {}}, push)


def test_browser_shards_cover_product_prs_and_queue_entries_once() -> None:
    jobs = _ci()["jobs"]
    assert "ui-e2e-smoke" not in jobs
    assert "ui-e2e-shard" in jobs["ui-e2e"]["needs"]
    for event in ("pull_request", "merge_group"):
        assert all(_runs(jobs["ui-e2e-shard"], context) for context in _contexts(event))


def test_runbook_required_checks_name_real_jobs() -> None:
    """The documented required checks are exact names GitHub reports."""
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text.split("### Required checks", 1)[1].split("\n#", 1)[0]
    names = re.findall(r"^\d+\. `([^`]+)`", section, re.MULTILINE)
    assert len(names) >= 8
    reported: set[str] = set()
    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        reported.update(str(job.get("name", key)) for key, job in (document.get("jobs") or {}).items())
    reported.add("CodeQL")  # the code-scanning app's result context
    assert set(names) <= reported, set(names) - reported
    assert not any("${{" in name for name in names), "matrix job names are not stable contexts"


def test_only_confirmed_prose_prs_select_smoke_and_skip_expensive_lanes() -> None:
    jobs = _ci()["jobs"]
    for event in ("pull_request", "merge_group"):
        for context in _contexts(event):
            changes = context["needs"].changes
            for output in FLAGS:
                changes.outputs.prose_only = output
                light = event == "pull_request" and changes.result == "success" and output == "true"
                assert _runs(jobs["test-smoke"], context) == light
                assert _runs(jobs["ui-unit"], context) == (_runs(jobs["ui"], context) and not light)
                for name in (
                    "test-shard",
                    "ui-standalone",
                    "ui-e2e-shard",
                    "graph-performance",
                    "output-scale-performance",
                    "sdk-import-smoke",
                ):
                    assert _runs(jobs[name], context) != light, (event, output, changes.result, name)
                if light:
                    for name in (
                        "ui-unit",
                        "ui-container-smoke",
                        "ui-product-proof",
                        "ui-export",
                        "endpoint-packaging",
                        "postgres-integration",
                        "test-alpine",
                        "mcp-images",
                        "api-image",
                    ):
                        assert not _runs(jobs[name], context), name
                changes.outputs.ui = "true"
                for name in ("ui-e2e", "test-core", "test", "security", "lint", "build"):
                    assert _runs(jobs[name], context), name


def test_plan_only_when_the_pr_consumes_affected_shards() -> None:
    jobs = _ci()["jobs"]
    planner = _step(jobs["changes"], "Plan affected-test shards")
    assert planner.get("if") == "github.event_name == 'pull_request' && steps.classify.outputs.prose_only == 'true'"
    assert "needs.changes.outputs.prose_only == 'true'" in jobs["test-smoke"]["if"]
    assert "needs.changes.outputs.prose_only != 'true'" in jobs["test-shard"]["if"]


def test_only_result_checks_use_lightweight_runners() -> None:
    jobs = _ci()["jobs"]
    slim = {name for name, job in jobs.items() if job.get("runs-on") == "ubuntu-slim"}
    assert slim == {"ui-e2e", "test-core", "test"}
    for name in slim:
        job = jobs[name]
        assert job["permissions"] == {"contents": "read"}
        assert job["timeout-minutes"] <= 5
        assert all("run" in step and "uses" not in step for step in job["steps"])


def test_dashboard_type_metadata_can_only_be_seeded_by_trusted_main_builds() -> None:
    job = _ci()["jobs"]["ui-standalone"]
    save = next(step for step in job["steps"] if step.get("name") == "Save dashboard type metadata")
    for event in EVENTS:
        for context in _contexts(event):
            if event == "schedule":
                assert _runs(job, context)
            for ref in ("refs/heads/main", "refs/heads/other", "refs/pull/17/merge"):
                context["github"].ref = ref
                trusted = ref == "refs/heads/main" and event in ("push", "schedule")
                assert _runs(save, context) == trusted


def test_full_shard_retries_only_checkout_and_checks_the_event_commit_before_local_actions() -> None:
    steps = _ci()["jobs"]["test-shard"]["steps"]
    first, retry, verify, setup = steps[:4]
    assert first["timeout-minutes"] == 1
    assert first["continue-on-error"] is True
    assert first["uses"].startswith("actions/checkout@")
    assert retry["uses"] == first["uses"]
    assert retry["with"] == first["with"] == {"persist-credentials": False}
    assert "if" not in first
    for outcome in ("success", "failure", "skipped"):
        steps_context = SimpleNamespace(**{first["id"]: SimpleNamespace(outcome=outcome)})
        assert _runs(retry, {"steps": steps_context}) == (outcome != "success")
    assert verify["run"].strip() == 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'
    assert "if" not in verify and "if" not in setup
    assert setup["uses"] == "./.github/actions/setup-python"
    assert not any(s.get("continue-on-error") for s in steps[1:])
    assert "if" not in _step(_ci()["jobs"]["test-shard"], "Run full correctness shard")
    for step in steps[3:]:
        if "always()" in step.get("if", ""):
            assert f"steps.{verify['id']}.outcome == 'success'" in step["if"]


def test_security_preserves_history_and_tags_without_fetching_all_historical_blobs() -> None:
    checkout = _ci()["jobs"]["security"]["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@")
    options = checkout["with"]
    assert options["filter"] == "blob:none"
    assert options["fetch-tags"] is True
    assert options["fetch-depth"] == "${{ needs.changes.result == 'success' && needs.changes.outputs.docs_only == 'true' && 1 || 0 }}"


def test_graph_and_postgres_use_the_same_verified_checkout_as_correctness() -> None:
    jobs = _ci()["jobs"]
    for name in ("graph-performance", "postgres-integration"):
        steps = jobs[name]["steps"]
        assert steps[:3] == jobs["test-shard"]["steps"][:3]
        assert steps[3]["uses"] == "./.github/actions/setup-python"
        assert not any(step.get("continue-on-error") for step in steps[1:])
    assert "if" not in _step(jobs["graph-performance"], "Run measured graph scale assertion")


def test_security_checkout_retry_keeps_the_same_history_and_cannot_skip_scanners() -> None:
    jobs = _ci()["jobs"]
    steps = jobs["security"]["steps"]
    first, retry, verify = steps[:3]
    assert first["id"] == "source" and "if" not in first
    assert first["timeout-minutes"] == 1 and first["continue-on-error"] is True
    assert retry["uses"] == first["uses"] and retry["with"] == first["with"]
    assert retry["if"] == "steps.source.outcome != 'success'"
    assert verify == jobs["test-shard"]["steps"][2]
    assert not any(step.get("continue-on-error") for step in steps[1:])


def test_only_scheduled_full_matrix_limits_parallelism():
    strategy = _full()["jobs"]["test-main"]["strategy"]
    assert strategy["max-parallel"] == "${{ github.event_name == 'schedule' && 8 || 16 }}"
    assert strategy["fail-fast"] is False
    assert len(strategy["matrix"]["python-version"]) * len(strategy["matrix"]["shard"]) == 96


def test_nightly_selection_cannot_mask_partial_planner_failure():
    run = _step(_full()["jobs"]["test-main"], "Run full correctness suite")["run"]
    assert 'uv run python scripts/pytest_ci_plan.py shard --index "${{ matrix.shard }}" --total "$FULL_SHARDS" > "$SELECTION"' in run
    assert 'mapfile -t TESTS < "$SELECTION"' in run
    assert 'export AGENT_BOM_PYTEST_SELECTION="$SELECTION"' in run


def test_image_jobs_verify_checkout_before_docker_login() -> None:
    jobs = _ci()["jobs"]
    for name in ("mcp-images", "api-image"):
        steps = jobs[name]["steps"]
        assert steps[:3] == jobs["test-shard"]["steps"][:3]
        assert steps[3]["name"] == "Authenticate Docker Hub pulls"
        assert not any(step.get("continue-on-error") for step in steps[1:])


def test_package_build_bounds_checkout_and_verifies_tree_before_build():
    steps = _ci()["jobs"]["build"]["steps"]
    first, retry, verify, setup = steps[1:5]
    assert first["timeout-minutes"] == 1 and first["continue-on-error"] is True
    assert first["id"] == "source" and first["uses"].startswith("actions/checkout@")
    assert retry["uses"] == first["uses"]
    assert retry["with"] == first["with"] == {"persist-credentials": False}
    assert retry["if"] == "steps.source.outcome == 'failure'"
    assert verify["run"] == _ci()["jobs"]["test-shard"]["steps"][2]["run"]
    assert verify["if"] == first["if"] == setup["if"]
    assert setup["uses"] == "./.github/actions/setup-python"
    assert not any(step.get("continue-on-error") for step in steps[2:])


def test_ci_preserves_seed_locality_and_fails_on_incomplete_plans():
    for job, name in [
        (_full()["jobs"]["test-main"], "Run full correctness suite"),
        (_ci()["jobs"]["test-shard"], "Run full correctness shard"),
    ]:
        run = _step(job, name)["run"]
        assert 'DIST=$(uv run python scripts/ci_pytest_workers.py --distribution "${TESTS[@]}")' in run
        assert all('--dist "$DIST"' in line for line in run.splitlines() if "uv run pytest " in line)
        assert ' > "$SELECTION"' in run and "< <(" not in run
        assert "trap 'rm -f \"$SELECTION\"' EXIT" in run


def test_pinned_npm_reuses_cached_tarball_without_skipping_verification():
    action = yaml.safe_load((ROOT / ".github/actions/setup-ui/action.yml").read_text())
    script = _step(action["runs"], "Pin npm")["run"]
    assert 'npm install -g --prefer-offline "npm@${NPM_VERSION}"' in script
    assert 'if [ "${actual}" != "${NPM_VERSION}" ]' in script


def test_full_matrix_assigns_all_modules_exactly_once_per_interpreter():
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    workflow = _full()
    files = discover_test_files(ROOT / "tests")
    shards = plan_shards(files, total=int(workflow["env"]["FULL_SHARDS"]), durations=load_durations(DURATIONS_FILE))
    assert all(shards)
    assert sorted(path for shard in shards for path in shard) == files
    assert workflow["jobs"]["test-main"]["strategy"]["matrix"]["shard"] == list(range(len(shards)))


def test_version_alignment_fetches_tag_commits_without_historical_file_contents() -> None:
    steps = _ci()["jobs"]["version-check"]["steps"]
    checkout = steps[0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"]["fetch-tags"] is True
    assert checkout["with"]["filter"] == "blob:none"
    verify = next(step["run"] for step in steps if "scripts/check_version_alignment.py" in step.get("run", ""))
    assert 'git rev-parse --verify "refs/tags/v$(cat PUBLISHED_VERSION)^{commit}"' in verify
