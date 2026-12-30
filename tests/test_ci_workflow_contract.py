"""Regression guards for CI path gating and duplicate-work prevention."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
FULL_MATRIX_WORKFLOW = ROOT / ".github" / "workflows" / "full-correctness.yml"
PRODUCT = "(github.event_name != 'pull_request' || needs.changes.result != 'success' || needs.changes.outputs.prose_only != 'true')"
QUEUE_GUARD = "needs.changes.outputs.queue_proven != 'true'"


def _ci() -> dict[str, object]:
    return yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))


def _full() -> dict[str, object]:
    """The reusable four-interpreter matrix and coverage floor (nightly, manual and release)."""
    return yaml.safe_load(FULL_MATRIX_WORKFLOW.read_text(encoding="utf-8"))


def test_main_docker_pulls_authenticate_before_setup_and_build() -> None:
    job = _ci()["jobs"]["docker"]
    assert "github.event_name != 'pull_request'" in job["if"]
    steps = job["steps"]
    login = next(step for step in steps if step.get("uses", "").startswith("docker/login-action@"))
    assert login["with"] == {
        "registry": "docker.io",
        "username": "${{ secrets.DOCKERHUB_USERNAME }}",
        "password": "${{ secrets.DOCKERHUB_READ_TOKEN || secrets.DOCKERHUB_TOKEN }}",
    }
    assert "if" not in login
    assert not login.get("continue-on-error", False)
    for step in steps:
        if step.get("uses", "").startswith(
            ("docker/setup-qemu-action@", "docker/setup-buildx-action@")
        ) or "docker buildx build" in step.get("run", ""):
            assert steps.index(login) < steps.index(step)


def test_native_image_export_is_owned_by_host_validator() -> None:
    steps = _ci()["jobs"]["docker"]["steps"]
    step = next(step for step in steps if step.get("name") == "agent-bom native image tar scan gate")
    script = step["run"]
    # Atomic JSON exports are private (0600). A different container UID makes
    # an otherwise successful scan unreadable to the host validation process.
    assert 'docker run --rm --user "$(id -u):$(id -g)"' in script
    assert "-o /workspace/native-image-scan.json" in script
    assert 'json.load(open("/tmp/native-image-scan.json"))' in script
    assert "if total_packages <= 0:" in script
    assert not step.get("continue-on-error", False)


def test_postgres_registry_credentials_exclude_forks_and_dependabot() -> None:
    service = _ci()["jobs"]["postgres-integration"]["services"]["postgres"]
    trusted = (
        "github.actor != 'dependabot[bot]' && "
        "(github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)"
    )
    credentials = service["credentials"]
    # The runner requires non-empty strings whenever these keys are present.
    # Anonymous pulls must receive an empty mapping, never blank key values.
    assert isinstance(credentials, str)
    expression = " ".join(credentials.split())
    assert expression.startswith("${{ fromJSON(")
    assert trusted in expression
    assert "&& secrets.DOCKERHUB_USERNAME && secrets.DOCKERHUB_READ_TOKEN &&" in expression
    assert "toJSON(secrets.DOCKERHUB_USERNAME)" in expression
    assert "toJSON(secrets.DOCKERHUB_READ_TOKEN)" in expression
    assert 'format(\'{{"username":{0},"password":{1}}}\',' in expression
    assert expression.endswith("|| '{}') }}")


def test_image_registry_login_excludes_forks_and_dependabot() -> None:
    jobs = _ci()["jobs"]
    steps = jobs["native-image"]["steps"]
    login = next(step for step in steps if step.get("uses", "").startswith("docker/login-action@"))
    assert " ".join(login["if"].split()) == (
        "env.DOCKERHUB_PULL_AUTH == 'true' && "
        "github.actor != 'dependabot[bot]' && "
        "(github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)"
    )
    assert login["with"]["username"] == "${{ secrets.DOCKERHUB_USERNAME }}"
    assert login["with"]["password"] == "${{ secrets.DOCKERHUB_READ_TOKEN }}"
    assert not login.get("continue-on-error", False)
    for job in ("native-image", "mcp-images", "api-image"):
        steps = jobs[job]["steps"]
        assert [step for step in steps if step.get("uses", "").startswith("docker/login-action@")] == [login]
        for step in steps:
            if step.get("uses", "").startswith("docker/setup-buildx-action@") or "docker build" in step.get("run", ""):
                assert steps.index(login) < steps.index(step)


def test_dependency_updates_share_one_scheduled_owner() -> None:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    groups = config["multi-ecosystem-groups"]
    assert set(groups) == {"weekly-maintenance"}
    assert groups["weekly-maintenance"]["schedule"]["interval"] == "weekly"
    assert groups["weekly-maintenance"]["open-pull-requests-limit"] == 1
    for update in config["updates"]:
        assert update["multi-ecosystem-group"] == "weekly-maintenance"
        assert update["patterns"] == ["*"]
        assert update["groups"]["security-updates"]["applies-to"] == "security-updates"

    lock_refresh = yaml.safe_load((ROOT / ".github" / "workflows" / "uv-lock-upgrade.yml").read_text())
    triggers = lock_refresh.get("on", lock_refresh.get(True))
    assert set(triggers) == {"workflow_dispatch"}


def test_timeout_policy_uses_the_locked_security_environment() -> None:
    steps = _ci()["jobs"]["security"]["steps"]
    install = next(step for step in steps if step.get("name") == "Install dependencies")
    timeout = next(step for step in steps if step.get("name") == "Workflow job timeout policy")
    assert steps.index(install) < steps.index(timeout)
    assert "--frozen" in install["run"]
    assert "pip install" not in timeout["run"]
    assert "uv run --no-sync python scripts/check_workflow_timeouts.py" in timeout["run"]


def test_cloud_sdk_drift_uses_checkout_lockfile() -> None:
    path = ROOT / ".github/workflows/cloud-sdk-drift.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["drift"]["steps"]
    scripts = "\n".join(step.get("run", "") for step in steps)
    assert any(step.get("uses") == "./.github/actions/setup-python" for step in steps)
    assert "uv sync --frozen" in scripts
    assert "pip install" not in scripts
    assert "uv run --no-sync python scripts/check_cloud_sdk_drift.py" in scripts


def test_path_classifier_covers_main_pushes() -> None:
    workflow = _ci()
    on = workflow.get(True, workflow.get("on", {}))
    assert isinstance(on, dict)
    assert "push" in on

    changes = workflow["jobs"]["changes"]
    assert "github.event_name == 'pull_request' || github.event_name == 'push'" in changes["if"]
    classify = next(step for step in changes["steps"] if step.get("id") == "classify")
    script = classify["run"]
    assert "status=success" in script
    assert 'git diff --name-only "$comparison_base" "$GITHUB_SHA"' in script
    assert "git ls-files" in script


def test_required_ci_contexts_use_docs_only_fast_paths_without_disappearing() -> None:
    """Branch-protection contexts must report success instead of being path-skipped."""
    jobs = _ci()["jobs"]
    assert "docs_only" in jobs["changes"]["outputs"]

    for name in ("security", "lint", "test", "build"):
        job = jobs[name]
        assert "changes" in job["needs"]
        assert "!cancelled()" in job["if"]

    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "scripts/classify_ci_changes.py" in workflow_text
    assert "Documentation-only safety checks" in workflow_text
    assert "Documentation-only test skip" not in workflow_text
    assert "Documentation-only package skip" in workflow_text


def test_non_required_heavy_jobs_are_path_gated() -> None:
    jobs = _ci()["jobs"]
    assert "needs.changes.outputs.helm == 'true'" in next(
        step["if"] for step in jobs["lint"]["steps"] if step.get("name") == "Render shipped Helm profiles"
    )
    assert "needs.changes.result != 'success'" in next(
        step["if"] for step in jobs["lint"]["steps"] if step.get("name") == "Render shipped Helm profiles"
    )


def test_enterprise_demo_contract_is_gated_and_packaged() -> None:
    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    build = (ROOT / ".github/workflows/docs-build.yml").read_text()
    assert "scripts/check_enterprise_demo_surfaces.py" in workflow_text
    assert "scripts/check_enterprise_demo_surfaces.py" in makefile
    assert "agent_bom/demo_estate/data/enterprise_observations.jsonl" in workflow_text
    assert "generate-static-demo-data.mjs" in build
    assert "verify-static-demo.mjs" in build
    assert "test:static-demo" in build


def test_pages_deployment_waits_for_its_verified_build() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/docs.yml").read_text())
    assert workflow["jobs"]["deploy"]["needs"] == "build"
    assert workflow["jobs"]["deploy"]["concurrency"] == {"group": "pages", "cancel-in-progress": False}


def test_dependency_security_skips_only_proven_docs_only_changes() -> None:
    workflow_path = ROOT / ".github" / "workflows" / "pr-security-gate.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert "scripts/classify_ci_changes.py" in workflow_path.read_text(encoding="utf-8")
    for name in ("code-scanning-config-pr", "pip-audit-pr", "self-scan-pr"):
        condition = jobs[name]["if"]
        assert "needs.changes.result != 'success'" in condition
        assert "needs.changes.outputs.docs_only != 'true'" in condition


def test_npm_audits_use_committed_lockfiles() -> None:
    """Advisory checks must use the bulk API without npm's retired fallback."""
    ci = CI_WORKFLOW.read_text(encoding="utf-8")
    release = RELEASE_WORKFLOW.read_text(encoding="utf-8")

    assert ci.count("check_npm_advisories.py package-lock.json") == 2
    assert release.count("check_npm_advisories.py package-lock.json") == 1
    assert "--npm-install-report" not in ci
    assert "--npm-install-report" not in release
    assert ci.count("npm ci --ignore-scripts --no-audit") == 1
    assert release.count("npm ci --ignore-scripts --no-audit") == 1
    assert "npm audit" not in ci
    assert "npm audit" not in release


def test_gitleaks_remains_unconditional_for_documentation_changes() -> None:
    workflow = (ROOT / ".github" / "workflows" / "gitleaks.yml").read_text(encoding="utf-8")
    assert "classify_ci_changes.py" not in workflow
    assert "paths-ignore" not in workflow
    steps = yaml.safe_load(workflow)["jobs"]["gitleaks"]["steps"]
    checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    # Keep every commit in the event range; fetch file contents on demand so
    # unrelated historical image blobs cannot consume the scan's time budget.
    assert checkout["with"]["fetch-depth"] == 0
    assert checkout["with"].get("filter") == "blob:none"
    scan = next(step["run"] for step in steps if step["name"] == "Scan the event's Git range")
    assert '"${PR_BASE_SHA}..${PR_HEAD_SHA}"' in scan
    assert '"${PUSH_BEFORE_SHA}..${CURRENT_SHA}"' in scan
    assert "continue-on-error" not in workflow


def test_main_ui_smoke_covers_every_ui_classifier_surface() -> None:
    """The main-push smoke must mirror paths that make PR UI validation run."""
    workflow = (ROOT / ".github" / "workflows" / "main-ui-smoke.yml").read_text(encoding="utf-8")
    for path in (
        '"ui/**"',
        '"action.yml"',
        '"contracts/**"',
        '"src/agent_bom/api/**"',
        '"src/agent_bom/graph/**"',
        '"src/agent_bom/context_graph.py"',
        '"src/agent_bom/graph/types.py"',
        '"src/agent_bom/models.py"',
    ):
        assert path in workflow


def test_path_gated_jobs_fail_closed_when_classifier_fails() -> None:
    jobs = _ci()["jobs"]
    for name in ("ui-unit", "ui", "ui-e2e", "ui-container-smoke", "endpoint-packaging", "test-alpine"):
        condition = jobs[name]["if"]
        assert "needs.changes.result != 'success'" in condition


def test_path_gated_jobs_remain_cancellable() -> None:
    jobs = _ci()["jobs"]
    for name in (
        "ui-unit",
        "ui",
        "endpoint-packaging",
        "test",
        "sdk-import-smoke",
        "postgres-integration",
        "test-alpine",
        "action-dogfood",
        "ui-e2e",
        "ui-e2e-shard",
        "ui-container-smoke",
        "graph-performance",
        "output-scale-performance",
    ):
        condition = jobs[name]["if"]
        assert "!cancelled()" in condition
        assert "always()" not in condition


def test_postgres_integration_uses_a_persistent_audit_signing_key() -> None:
    """A durable shared audit ledger must never use a process-local key."""
    postgres_env = _ci()["jobs"]["postgres-integration"]["env"]

    assert postgres_env["AGENT_BOM_POSTGRES_URL"]
    assert postgres_env["AGENT_BOM_AUDIT_HMAC_KEY"] == "ci-postgres-audit-signing-key"


def _postgres_contract_suites() -> list[str]:
    """Evaluate the step's SUITES array in bash, exactly as the runner does."""
    import subprocess

    steps = _ci()["jobs"]["postgres-integration"]["steps"]
    script = next(step["run"] for step in steps if step.get("name") == "Run real Postgres storage contract")
    start = script.index("SUITES=(")
    block = script[start : script.index("\n)", start) + 2]
    result = subprocess.run(["bash", "-c", block + '\nprintf "%s\\n" "${SUITES[@]}"'], capture_output=True, text=True, check=True)
    return result.stdout.split()


def test_postgres_storage_contract_passes_every_listed_suite_to_one_pytest_command() -> None:
    """Every listed suite reaches the planner, and the partition reaches one pytest command."""
    steps = _ci()["jobs"]["postgres-integration"]["steps"]
    script = next(step["run"] for step in steps if step.get("name") == "Run real Postgres storage contract")
    suites = _postgres_contract_suites()
    listed = [token for token in script.split() if token.startswith("tests/") and token.endswith(".py")]
    assert suites == listed, "every listed suite must be an element of SUITES"
    assert all((ROOT / suite).is_file() for suite in suites)
    for suite in ("tests/test_tenant_quota_store.py", "tests/test_tenant_graph_retention_store.py", "tests/test_storage_sql.py"):
        assert suite in suites
    commands = [line.strip() for line in script[script.index("\n)", script.index("SUITES=(")) + 2 :].splitlines() if line.strip()]
    assert sum("uv run pytest " in command for command in commands) == 1
    assert '--files "${SUITES[@]}"' in next(command for command in commands if "pytest_ci_plan.py shard" in command)


def test_test_job_timeout_leaves_margin_over_observed_worst_case() -> None:
    """Split the workload while retaining a finite ceiling for every main shard."""
    assert _full()["jobs"]["test-main"]["timeout-minutes"] == 60


def test_changed_domain_timeout_stays_bounded_with_duration_sized_shards() -> None:
    """Broad selections get more shards instead of increasing the per-job timeout."""
    job = _ci()["jobs"]["test-smoke"]
    assert job["timeout-minutes"] == 15
    assert "fromJSON(needs.changes.outputs.affected_shards" in job["strategy"]["matrix"]["shard"]


def test_full_correctness_matrix_covers_every_supported_python_minor() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    supported = {
        classifier.rsplit(" :: ", 1)[-1]
        for classifier in project["classifiers"]
        if classifier.startswith("Programming Language :: Python :: 3.")
    }
    matrix = set(_full()["jobs"]["test-main"]["strategy"]["matrix"]["python-version"])

    assert matrix == supported


def test_local_test_target_enforces_the_ci_coverage_floor() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    test_target = makefile.split("test:  ## Run unit tests", 1)[1].split("\n\n", 1)[0]

    assert "--cov-fail-under=75" in test_target


def test_version_alignment_fails_fast_when_uv_lock_is_stale() -> None:
    """Reject dependency drift before Docker and full-suite jobs consume runners."""
    steps = _ci()["jobs"]["version-check"]["steps"]
    lock_check_index = next(index for index, step in enumerate(steps) if step.get("name") == "Verify uv lockfile freshness")
    dependency_install_index = next(
        index for index, step in enumerate(steps) if step.get("name") == "Install dependencies for CLI smoke checks"
    )

    assert steps[lock_check_index]["run"] == "uv lock --check"
    assert lock_check_index < dependency_install_index


def test_alpine_subset_checks_node_and_git_before_merge() -> None:
    job = _ci()["jobs"]["test-alpine"]
    step = next(step for step in job["steps"] if step.get("name") == "Run tests (musl)")
    subset = step["run"].split("else", 1)[1]
    assert "tests/test_commit_signing_workflow.py::test_signed_and_signed_off" in subset
    assert "tests/test_ci_fuzz_build.py" in subset
    assert "tests/test_release_storefront_contract.py::test_capture_input_digest_matches_the_javascript_mirror" in subset


def test_alpine_full_suite_timeout_leaves_musl_headroom() -> None:
    """Every musl shard retains a finite 45-minute execution ceiling."""
    assert _ci()["jobs"]["test-alpine"]["timeout-minutes"] == 45


def test_alpine_full_suite_uses_bounded_parallelism() -> None:
    """The musl full suite must finish without overcommitting the hosted runner."""
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    alpine = text.split("      - name: Run tests (musl)", 1)[1].split("  # 3c. Release Surface Consistency Check", 1)[0]
    full_suite = next(line for line in alpine.splitlines() if 'AGENT_BOM_PYTEST_SELECTION="$SELECTION" uv run pytest tests ' in line)

    assert "-n 2" in full_suite
    assert '--dist "$DIST"' in full_suite


def test_alpine_full_suite_shards_without_dropping_coverage() -> None:
    job = _ci()["jobs"]["test-alpine"]
    assert job["strategy"]["fail-fast"] is False
    assert job["strategy"]["matrix"]["shard"] == (
        "${{ fromJSON(((needs.changes.outputs.alpine_full == 'true' && github.event_name != 'pull_request') "
        "|| github.event_name == 'schedule') && '" + str(list(range(24))) + "' || '[0]') }}"
    )
    step = next(step for step in job["steps"] if step.get("name") == "Run tests (musl)")
    assert step["shell"] == "bash"
    assert step["env"]["ALPINE_SHARD"] == "${{ matrix.shard }}"
    assert 'scripts/pytest_ci_plan.py shard --index "$ALPINE_SHARD" --total "$ALPINE_TOTAL" > "$SELECTION"' in step["run"]
    assert 'if [ ! -s "$SELECTION" ]; then' in step["run"]
    assert '-m "not network and not slow and not graph_performance"' in step["run"]


def test_alpine_runs_measured_budgets_in_their_own_process() -> None:
    """RSS and wall-clock budgets measure one process: an xdist worker that already ran
    thousands of tests starts the workflow budget at ~900 MiB instead of ~260 MiB."""
    from scripts.pytest_ci_affected import ISOLATED_GRAPH_BUDGETS

    job = _ci()["jobs"]["test-alpine"]
    step = next(step for step in job["steps"] if "-m graph_performance" in step.get("run", ""))
    # Shard 1 exists only in the full musl suite, which is the run that shards graph_performance away.
    assert step["if"] == "matrix.shard == 1"
    assert not step.get("continue-on-error", False)
    budget_line, rest_line = (line.strip() for line in step["run"].splitlines() if "uv run pytest" in line)
    assert set(ISOLATED_GRAPH_BUDGETS) == {word for word in budget_line.split() if word.startswith("tests/")}
    assert "-m graph_performance" in budget_line
    for line in (budget_line, rest_line):
        assert "-n " not in line and "--cov" not in line
    # Every other graph_performance test still runs on musl, in a second process.
    assert rest_line.split()[3] == "tests"
    assert '-m "graph_performance and not network and not slow"' in rest_line
    assert {f"--ignore={path}" for path in ISOLATED_GRAPH_BUDGETS} <= set(rest_line.split())


def test_pull_request_pytest_reports_slowest_tests() -> None:
    """PR runs surface the slowest tests so timeout regressions have evidence."""
    jobs = _ci()["jobs"]
    smoke_run = next(step["run"] for step in jobs["test-smoke"]["steps"] if step.get("name") == "Run affected tests and contract smoke")
    main_run = next(step["run"] for step in _full()["jobs"]["test-main"]["steps"] if step.get("name") == "Run full correctness suite")

    assert "--durations=50" in smoke_run
    assert "--durations=50" in main_run
    coverage_line = next(line.strip() for line in main_run.splitlines() if "--cov=agent_bom" in line)
    assert "--cov-fail-under=0" in coverage_line
    assert "--cov-report=" in coverage_line


PR_EXCLUDED_POST_MERGE_JOBS = ("docker",)


REQUIRED_CI_JOBS = ("security", "lint", "build", "test")
SHARD_STEP = "Run full correctness shard"


def _marker_filter(run: str) -> str:
    return run.split(' -m "', 1)[1].split('"', 1)[0]


def test_pull_requests_run_full_shards_while_nightly_keeps_the_matrix() -> None:
    """PRs and the queue prove the full shards; nightly, manual and release runs prove the matrix."""
    jobs = _ci()["jobs"]
    nightly_or_manual = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
    assert jobs["test-main"]["if"] == "${{ !cancelled() && " + nightly_or_manual + " }}"
    assert jobs["test-main"]["uses"] == "./.github/workflows/full-correctness.yml"
    assert "steps" not in jobs["test-main"]
    assert "test-coverage" not in jobs
    assert jobs["test-shard"]["if"] == (
        "${{ !cancelled() && "
        + PRODUCT
        + " && (github.event_name == 'pull_request' || github.event_name == 'merge_group' || (github.event_name == 'push' && "
        + QUEUE_GUARD
        + ")) }}"
    )
    assert "test-queue-shard" not in jobs
    assert "needs.changes.outputs.postgres != 'false'" in jobs["postgres-integration"]["if"]
    assert "needs.changes.outputs.prose_only == 'true'" in jobs["test-smoke"]["if"]
    assert "test-pr-shard" not in jobs
    for name in PR_EXCLUDED_POST_MERGE_JOBS:
        condition = jobs[name]["if"]
        assert "github.event_name != 'pull_request'" in condition, name
        assert "!cancelled()" in condition, name


def test_shards_run_the_whole_suite_on_the_merge_result() -> None:
    jobs = _ci()["jobs"]
    shard = jobs["test-shard"]
    assert shard["name"] == "Full correctness shard (${{ matrix.shard }}, Python 3.13)"
    assert shard["needs"] == "changes"
    assert "ref" not in shard["steps"][0].get("with", {})
    setup = next(step for step in shard["steps"] if step.get("uses") == "./.github/actions/setup-python")
    assert setup["with"]["python-version"] == "3.13"
    assert shard["strategy"]["fail-fast"] is False
    indexes = shard["strategy"]["matrix"]["shard"]
    assert indexes == list(range(len(indexes))) and len(indexes) >= 2
    # The largest graph shard reached 68% at the former 20-minute ceiling.
    assert shard["timeout-minutes"] == 45
    assert "cancel-in-progress" not in shard.get("concurrency", {})

    run = next(step["run"] for step in shard["steps"] if step.get("name") == SHARD_STEP)
    assert '--total "${{ strategy.job-total }}"' in run
    assert '--index "${{ matrix.shard }}"' in run
    assert "--durations=" in run
    main_run = next(step["run"] for step in _full()["jobs"]["test-main"]["steps"] if step.get("name") == "Run full correctness suite")
    main_filters = {_marker_filter(line) for line in main_run.splitlines() if "uv run pytest " in line}
    assert main_filters == {_marker_filter(run)}


def test_shards_partition_every_test_module_exactly_once() -> None:
    import subprocess
    import sys

    shard = _ci()["jobs"]["test-shard"]
    total = len(shard["strategy"]["matrix"]["shard"])
    selected: list[str] = []
    for index in range(total):
        result = subprocess.run(
            [sys.executable, "scripts/pytest_ci_plan.py", "shard", "--index", str(index), "--total", str(total)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        lines = result.stdout.split()
        assert lines, index
        selected.extend(lines)
    every = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / "tests").rglob("test_*.py") if path.is_file())
    assert len(selected) == len(set(selected))
    assert sorted(selected) == every


def test_required_contexts_report_on_pull_request_and_merge_group() -> None:
    """Required contexts report on every event that can gate a merge."""
    workflow = _ci()
    triggers = workflow.get(True, workflow.get("on", {}))
    assert triggers["merge_group"] == {"types": ["checks_requested"]}
    for name in REQUIRED_CI_JOBS:
        expected = "${{ !cancelled() }}" if name == "test" else "${{ !cancelled() && " + QUEUE_GUARD + " }}"
        assert workflow["jobs"][name]["if"] == expected, name
    assert workflow["jobs"]["test"]["name"] == "Test (Python 3.13)"
    for name in ("codeql.yml", "pr-security-gate.yml", "dependency-review.yml"):
        other = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))
        assert other.get(True, other.get("on", {}))["merge_group"] == {"types": ["checks_requested"]}, name


def test_dependency_review_passes_merge_groups_without_a_pr_diff() -> None:
    """`Dependency Review` is required; a queue stalls on any context that never reports.

    The review diffs one pull request's dependency snapshot against its base,
    which a merge group does not have. Each queued PR already passed it, so the
    merge-group run reports success without calling the action, and concurrent
    groups must not cancel each other (they carry no PR number).
    """
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "dependency-review.yml").read_text(encoding="utf-8"))
    assert "github.ref" in workflow["concurrency"]["group"]
    job = workflow["jobs"]["dependency-review"]
    assert job["name"] == "Dependency Review"
    assert "if" not in job, "the required context must report on every event"
    steps = {step.get("name"): step for step in job["steps"]}
    assert steps["Pass merge group"]["if"] == "github.event_name == 'merge_group'"
    for name in ("Detect dependency-workflow bootstrap PR", "Skip dependency review", "Review dependency changes"):
        assert "github.event_name != 'merge_group'" in steps[name]["if"], name


def test_runbook_keeps_strict_protection_and_documents_pr_shards() -> None:
    """The runbook states the merge-group shard count and keeps strict protection."""
    runbook = " ".join((ROOT / "docs" / "operations" / "CI_RUNBOOK.md").read_text(encoding="utf-8").split())
    total = len(_ci()["jobs"]["test-shard"]["strategy"]["matrix"]["shard"])
    assert f"split into {total} parallel shards" in runbook
    assert "-F strict=false" not in runbook
    assert "rulesets" not in runbook
    assert "| Merge queue |" not in runbook


def test_main_push_aggregator_requires_the_full_suite() -> None:
    """A green main run must mean every lane its commit needs actually passed.

    A push the merge queue already proved relies on that merge-group run; any
    other push proves the full shards and post-merge lanes itself. The release
    gate (scripts/check_release_main_ci.py) reads both runs for the exact SHA.
    """
    jobs = _ci()["jobs"]
    core = jobs["test-core"]
    lanes = (
        "test-smoke",
        "test-main",
        "test-shard",
        "graph-performance",
        "output-scale-performance",
        "sdk-import-smoke",
        "postgres-integration",
    )
    for lane in lanes:
        assert lane in core["needs"], lane
    run = next(step["run"] for step in core["steps"] if step.get("name") == "Require every applicable correctness lane")
    assert 'if [ "$EVENT_NAME" != "pull_request" ]' not in run
    for variable in ("MAIN_RESULT", "SHARD_RESULT", "GRAPH_RESULT", "OUTPUT_SCALE_RESULT", "SDK_SMOKE_RESULT", "POSTGRES_RESULT"):
        assert f'"${variable}"' in run
    assert core["steps"][0]["env"]["EVENT_NAME"] == "${{ github.event_name }}"
    assert core["steps"][0]["env"]["QUEUE_PROVEN"] == "${{ needs.changes.outputs.queue_proven == 'true' }}"

    required = jobs["test"]
    assert required["name"] == "Test (Python 3.13)"
    assert "test-core" in required["needs"]
    assert "docker" in required["needs"]
    docker_required = required["steps"][0]["env"]["DOCKER_REQUIRED"]
    assert "pull_request" not in docker_required
    assert "refs/heads/main" in docker_required


def test_ci_runs_nightly_with_full_musl_suite() -> None:
    workflow = _ci()
    on = workflow.get(True, workflow.get("on", {}))
    assert on["schedule"]
    alpine = workflow["jobs"]["test-alpine"]
    run_step = next(step for step in alpine["steps"] if step.get("name") == "Run tests (musl)")
    assert "github.event_name == 'schedule'" in run_step["env"]["ALPINE_FULL"]


def test_pull_request_classifiers_diff_from_the_merge_base() -> None:
    """A two-dot diff against a newer base pulls main's own commits into the PR.

    ``base.sha`` is main's tip when the PR event fired, not the branch point.
    ``git diff base head`` then lists every file main changed since the branch
    point, so unrelated lanes run and the changed-domain selector over-selects.
    """
    two_dot = 'git diff --name-only "${{ github.event.pull_request.base.sha }}" "${{ github.event.pull_request.head.sha }}"'
    three_dot = 'git diff --name-only "${{ github.event.pull_request.base.sha }}...${{ github.event.pull_request.head.sha }}"'
    for name in ("ci.yml", "pr-security-gate.yml"):
        text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        assert two_dot not in text, name
        assert three_dot in text, name
    assert CI_WORKFLOW.read_text(encoding="utf-8").count(three_dot) == 3


def test_pr_runs_cancel_superseded_runs_and_every_main_push_completes() -> None:
    # A cancelled main run leaves the README build badge reading "failing"
    # and no verdict for that commit; every main push must finish.
    concurrency = _ci()["concurrency"]
    assert "github.event.pull_request.number" in concurrency["group"]
    assert "github.event_name" in concurrency["group"]
    # Main pushes need distinct groups: disabling cancellation alone still
    # allows GitHub's single pending slot to replace an older queued commit.
    assert "github.event_name == 'push' && github.ref == 'refs/heads/main' && github.sha" in concurrency["group"]
    assert "github.ref" in concurrency["group"]
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    for name in ("codeql.yml", "pr-security-gate.yml"):
        other = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))
        assert other["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}", name


# Lanes each event must prove; every other lane must be skipped or succeed.
# PRs and merge groups prove the sharded 3.13 suite;
# a main push the queue already proved needs nothing more; any other main push
# proves what a merge group would; nightly and manual runs prove the matrix.
_EVENT_PROOF = {
    "pull_request": ("POSTGRES_RESULT", "SHARD_RESULT", "GRAPH_RESULT", "OUTPUT_SCALE_RESULT", "SDK_SMOKE_RESULT"),
    "merge_group": (
        "POSTGRES_RESULT",
        "SHARD_RESULT",
        "GRAPH_RESULT",
        "OUTPUT_SCALE_RESULT",
        "SDK_SMOKE_RESULT",
    ),
    "push": (),
    "push_unproven": (
        "POSTGRES_RESULT",
        "SHARD_RESULT",
        "GRAPH_RESULT",
        "OUTPUT_SCALE_RESULT",
        "SDK_SMOKE_RESULT",
    ),
    "schedule": (
        "SMOKE_RESULT",
        "POSTGRES_RESULT",
        "MAIN_RESULT",
        "GRAPH_RESULT",
        "OUTPUT_SCALE_RESULT",
        "SDK_SMOKE_RESULT",
    ),
    "workflow_dispatch": (
        "SMOKE_RESULT",
        "POSTGRES_RESULT",
        "MAIN_RESULT",
        "GRAPH_RESULT",
        "OUTPUT_SCALE_RESULT",
        "SDK_SMOKE_RESULT",
    ),
}


def _run_correctness_gate(event: str, results: dict[str, str]) -> bool:
    """``push`` is a push the merge queue proved; ``push_unproven`` is any other main push."""
    import os
    import subprocess

    step = _ci()["jobs"]["test-core"]["steps"][0]
    env = {
        **os.environ,
        **dict.fromkeys(step["env"], "skipped"),
        "EVENT_NAME": "push" if event.startswith("push") else event,
        "QUEUE_PROVEN": "true" if event == "push" else "false",
        "POSTGRES_REQUIRED": "true",
        **results,
    }
    return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True).returncode == 0


def test_correctness_gate_requires_exactly_the_lanes_each_event_proves() -> None:
    for event, proof in _EVENT_PROOF.items():
        assert _run_correctness_gate(event, dict.fromkeys(proof, "success")), event
        for lane in proof:
            for outcome in ("failure", "skipped", "cancelled"):
                results = {**dict.fromkeys(proof, "success"), lane: outcome}
                assert not _run_correctness_gate(event, results), (event, lane, outcome)


def test_correctness_gate_rejects_a_failed_lane_that_the_event_does_not_require() -> None:
    for event, proof in _EVENT_PROOF.items():
        for lane in ("MAIN_RESULT", "SHARD_RESULT", "GRAPH_RESULT"):
            if lane in proof:
                continue
            results = {**dict.fromkeys(proof, "success"), lane: "failure"}
            assert not _run_correctness_gate(event, results), (event, lane)


def test_ui_validation_and_e2e_run_in_separate_jobs() -> None:
    jobs = _ci()["jobs"]
    fast = {step.get("name") for step in jobs["ui"]["steps"]}
    assert {"UI lint", "Graph schema codegen — Python ↔ TypeScript drift gate"} <= fast
    assert "UI E2E" not in fast
    assert "UI container smoke test" not in fast

    export = jobs["ui-export"]
    assert "UI static-export build (release parity)" in {step.get("name") for step in export["steps"]}
    assert export["if"].replace(PRODUCT + " && ", "") == jobs["ui"]["if"]
    assert "NEXT_EXPORT=1 npm run build" in CI_WORKFLOW.read_text(encoding="utf-8")

    full = {step.get("name") for step in jobs["ui-e2e-shard"]["steps"]}
    assert {"Restore verified dashboard", "UI E2E"} <= full
    assert "UI container smoke test" in {step.get("name") for step in jobs["ui-container-smoke"]["steps"]}
    assert "needs.changes.outputs.ui == 'true'" in jobs["ui-e2e"]["if"]


def test_mypy_cache_is_restored_on_prs_and_saved_only_from_main() -> None:
    steps = _ci()["jobs"]["lint"]["steps"]
    restore = next(step for step in steps if str(step.get("uses", "")).startswith("actions/cache/restore@"))
    save = next(step for step in steps if str(step.get("uses", "")).startswith("actions/cache/save@"))
    mypy = next(step for step in steps if step.get("name") == "MyPy")
    assert steps.index(restore) < steps.index(mypy) < steps.index(save)
    assert restore["with"]["path"] == save["with"]["path"] == ".mypy_cache"
    assert "hashFiles('uv.lock')" in restore["with"]["key"]
    assert "github.event_name == 'push'" in save["if"]
    assert "refs/heads/main" in save["if"]
    # A queue-proven push skips Lint, so the nightly run on main also refreshes the cache.
    assert "github.event_name == 'schedule'" in save["if"]


def test_fuzzing_runs_after_merge_not_on_pull_requests() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/cflite-pr.yml").read_text())
    triggers = workflow.get(True, workflow.get("on", {}))
    assert "pull_request" not in triggers
    assert "push" in triggers and "schedule" in triggers
    main_fuzz = workflow["jobs"]["Main-Fuzzing"]
    assert set(workflow["jobs"]) == {"Main-Fuzzing"}
    assert "workflow_dispatch" in triggers
    assert sum("build_fuzzers" in step.get("uses", "") for step in main_fuzz["steps"]) == 1
    run = next(step for step in main_fuzz["steps"] if "run_fuzzers" in str(step.get("uses", "")))
    assert run["with"]["mode"] == "batch"
    assert run["with"]["fuzz-seconds"] == "${{ github.event_name == 'push' && 60 || 600 }}"


def test_codeql_pr_analysis_skips_test_code_only() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())
    init = next(step for step in workflow["jobs"]["analyze-python"]["steps"] if "codeql-action/init" in str(step.get("uses", "")))
    config = yaml.safe_load(init["with"]["config"])
    assert config["paths-ignore"] == ["tests/**"]
    assert init["with"]["queries"] == "security-extended"


def test_runtime_acceptance_is_post_merge_for_broad_api_changes() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/runtime-acceptance.yml").read_text())
    triggers = workflow.get(True, workflow.get("on", {}))
    paths = triggers["pull_request"]["paths"]
    assert "src/agent_bom/api/**" not in paths
    # Gateway/runtime source edits are proven on the main push; on PRs the
    # 6-10 minute kind lane runs only for chart, runtime deploy or lane changes.
    assert not any(path.startswith("src/") for path in paths), paths
    assert {"deploy/helm/**", "deploy/runtime/**", ".github/workflows/runtime-acceptance.yml"} <= set(paths)
    assert triggers["push"] == {"branches": ["main"]}


def test_dependency_review_skips_the_api_diff_when_no_manifest_changed() -> None:
    """The required check stays, but a docs-only PR must not wait on a dependency snapshot diff."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/dependency-review.yml").read_text())
    steps = workflow["jobs"]["dependency-review"]["steps"]
    checkout = next(step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 2
    bootstrap = next(step for step in steps if step.get("id") == "bootstrap")
    for manifest in ("pyproject\\.toml", "uv\\.lock", "package-lock\\.json", "Dockerfile[^/]*", "Chart\\.yaml", "^\\.github/"):
        assert manifest in bootstrap["run"], manifest
    review = next(step for step in steps if str(step.get("uses", "")).startswith("actions/dependency-review-action@"))
    assert review["if"] == "github.event_name != 'merge_group' && steps.bootstrap.outputs.skip != 'true'"

    alert = yaml.safe_load((ROOT / ".github/workflows/main-failure-alert.yml").read_text())
    watched = alert.get(True, alert.get("on", {}))["workflow_run"]["workflows"]
    assert {"CI/CD Pipeline", "Runtime Helm Acceptance", "ClusterFuzzLite"} <= set(watched)


def test_python_smoke_gate_combines_changed_domain_and_cross_surface_contracts() -> None:
    """Every Python PR gets quick relevant and product-boundary feedback."""
    smoke = _ci()["jobs"]["test-smoke"]
    run = next(step["run"] for step in smoke["steps"] if step.get("name") == "Run affected tests and contract smoke")

    assert "scripts/pytest_ci_affected.py" in run
    from scripts.pytest_ci_affected import SMOKE_TESTS

    assert "--include-smoke" in run
    assert "tests/test_cli_entry_points.py" in SMOKE_TESTS
    assert "tests/test_product_surface_contract.py" in SMOKE_TESTS
    assert "tests/api/test_api_scan_findings_wiring.py" in SMOKE_TESTS
    assert "tests/api/test_live_export_contracts.py" in SMOKE_TESTS


def test_readme_contracts_run_for_ui_and_documentation_only_changes() -> None:
    """Public presentation edits must fail PR CI before the full main suite."""
    smoke = _ci()["jobs"]["test-smoke"]
    steps = smoke["steps"]
    for step in steps:
        if "uses" in step or step.get("name") in {"Install dependencies", "Run affected tests and contract smoke"}:
            assert step.get("if") is None
    run = next(step["run"] for step in steps if step.get("name") == "Run affected tests and contract smoke")
    from scripts.pytest_ci_affected import SMOKE_TESTS

    assert "--include-smoke" in run
    for contract in (
        "test_doc_architecture_svgs.py",
        "test_public_frontdoor_contract.py",
        "test_public_docs_cli_alignment.py",
        "test_readme_demo_excerpt.py",
    ):
        assert f"tests/{contract}" in SMOKE_TESTS


def test_required_package_build_starts_immediately() -> None:
    """Build Package is a required context; it must not queue behind other lanes."""
    assert _ci()["jobs"]["build"]["needs"] == ["changes"]


def test_measured_graph_heap_assertion_has_dedicated_conditional_job() -> None:
    """The six-minute scale assertion is required only on relevant PRs and main."""
    workflow = _ci()
    assert "graph_performance" in workflow["jobs"]["changes"]["outputs"]
    graph_job = workflow["jobs"]["graph-performance"]
    run = next(step["run"] for step in graph_job["steps"] if step.get("name") == "Run measured graph scale assertion")
    assert "-m graph_performance" in run

    graph_test = (ROOT / "tests" / "graph" / "test_store_backed_build_wiring.py").read_text(encoding="utf-8")
    assert "@pytest.mark.graph_performance" in graph_test

    nightly = (ROOT / ".github" / "workflows" / "perf-scale-evidence.yml").read_text(encoding="utf-8")
    assert "-m graph_performance" in nightly


def test_trace_capacity_is_opt_in_bounded_and_preserves_every_attempt() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/perf-scale-evidence.yml").read_text())
    triggers = workflow.get(True, workflow.get("on", {}))
    assert triggers["workflow_dispatch"]["inputs"]["trace_collection"]["default"] is False
    job = workflow["jobs"]["trace-collection"]
    assert job["if"] == "github.event_name == 'workflow_dispatch' && inputs.trace_collection == true"
    assert job["permissions"] == {"contents": "read"}
    assert job["timeout-minutes"] <= 20
    run = next(step["run"] for step in job["steps"] if step.get("name") == "Measure all three bounded runs")
    for required in (
        "for attempt in 1 2 3",
        "CPUQuota=200%",
        "MemoryMax=2G",
        "AGENT_BOM_WORKER_THREAD_LIMIT=2",
        "AGENT_BOM_EXPERIMENTAL=traces",
        "--workers 3 --pages 10 --rows 100",
        "--p95-limit-ms 5000 --slowdown-limit 4",
        "status=1",
        'exit "$status"',
    ):
        assert required in run
    assert "continue-on-error" not in job
    artifact = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/upload-artifact@"))
    assert artifact["if"] == "always()"
    for receipt in ("*/receipt.json", "*/attempts.jsonl", "*.log", "resources.txt"):
        assert receipt in artifact["with"]["path"]


def test_output_scale_budgets_run_in_a_dedicated_uninstrumented_lane() -> None:
    """Wall-clock budgets must not share coverage/xdist CPU with the full suite."""

    jobs = _ci()["jobs"]
    scale_job = jobs["output-scale-performance"]
    run = next(step["run"] for step in scale_job["steps"] if step.get("name") == "Run measured output scale assertions")
    setup = next(step for step in scale_job["steps"] if step.get("uses") == "./.github/actions/setup-python")

    assert setup["with"]["python-version"] == "3.11"
    assert scale_job["needs"] == "changes"
    assert _evaluate(scale_job["if"], "pull_request", {"queue_proven": ""})
    assert "tests/test_release_output_scale_contract.py" in run
    assert "-m output_performance" in run
    assert "--cov" not in run
    assert " -n " not in run

    main_run = next(step["run"] for step in _full()["jobs"]["test-main"]["steps"] if step.get("name") == "Run full correctness suite")
    assert "not slow" in main_run

    core = jobs["test-core"]
    assert "output-scale-performance" in core["needs"]
    core_run = next(step["run"] for step in core["steps"] if step.get("name") == "Require every applicable correctness lane")
    assert "OUTPUT_SCALE_RESULT" in core_run
    assert '"$OUTPUT_SCALE_RESULT"' in core_run

    scale_test = (ROOT / "tests" / "test_release_output_scale_contract.py").read_text(encoding="utf-8")
    assert "pytest.mark.slow" in scale_test
    assert "pytest.mark.output_performance" in scale_test


def test_scan_scale_budgets_run_in_the_measured_post_merge_lane() -> None:
    """The 40k-package and reference-image scale checks run uninstrumented, after merge."""

    jobs = _ci()["jobs"]
    scale_job = jobs["output-scale-performance"]
    run = next(step["run"] for step in scale_job["steps"] if step.get("name") == "Run measured scan scale assertions")

    assert "tests/test_scan_scale_contract.py" in run
    assert "tests/test_image_reference_cve_parity.py" in run
    assert "-m scan_performance" in run
    assert "--cov" not in run
    assert " -n " not in run
    assert scale_job["timeout-minutes"] >= 20
    for name in ("test_scan_scale_contract.py", "test_image_reference_cve_parity.py"):
        source = (ROOT / "tests" / name).read_text(encoding="utf-8")
        assert "pytest.mark.slow" in source
        assert "pytest.mark.scan_performance" in source


def test_security_reuses_typescript_install_for_build() -> None:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    security = text.split("  # 2. Linting + Type Checking", 1)[0]
    assert security.count("npm ci --ignore-scripts") == 1
    assert "The preceding SDK audit step installed this exact lockfile" in security


def test_graph_guard_does_not_rerun_full_graph_tests() -> None:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    guard = text.split("      - name: Graph accuracy fixture guard", 1)[1].split("      - name: DCM scanner self-check", 1)[0]
    assert "pytest" not in guard
    assert "rebaseline_graph_edges.py --dry-run" in guard


def test_stranded_ci_recovery_keeps_both_fallbacks_on_main() -> None:
    workflow = (ROOT / ".github/workflows" / "auto-retrigger-stranded.yml").read_text(encoding="utf-8")
    assert "scripts/dispatch_required_ci.sh" in workflow
    assert "scripts/retrigger_stranded_pr.sh" in workflow
    assert "github.event.pull_request" not in workflow


def test_self_scan_upload_filters_first_party_informational_skill_rows() -> None:
    pr_gate = (ROOT / ".github" / "workflows" / "pr-security-gate.yml").read_text(encoding="utf-8")
    post_merge = (ROOT / ".github" / "workflows" / "post-merge-self-scan.yml").read_text(encoding="utf-8")
    assert "filter_first_party_skill_sarif.py" in pr_gate
    assert "filter_first_party_skill_sarif.py" in post_merge


def test_ci_lint_scope_is_defined_once_in_the_makefile() -> None:
    """CI and ``make lint`` must not hold separate opinions about what is linted.

    They did: CI ran ``ruff check src/`` while the Makefile ran ``src/ tests/``,
    and neither covered ``scripts/`` — where the release gates, drift checks and
    documentation generators live. A dead local in
    ``scripts/generate_doc_architecture_svgs.py`` sat on ``main`` because no gate
    could see it.
    """
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    lint_paths = next(line.split(":=", 1)[1].split() for line in makefile.splitlines() if line.startswith("LINT_PATHS"))
    for required in ("src/", "tests/", "scripts/"):
        assert required in lint_paths, f"{required} is outside the linted scope"

    lint_steps = _ci()["jobs"]["lint"]["steps"]
    ruff = next(step for step in lint_steps if step.get("name") == "Ruff")
    assert "make lint-ruff" in ruff["run"], "CI must call the Makefile target, not restate the paths"
    assert "ruff check" not in ruff["run"], "CI restated the lint paths instead of reusing LINT_PATHS"


def test_dependency_review_keeps_mmh3_license_exception_package_scoped() -> None:
    """A metadata false positive must not globally allow CC-BY software."""
    workflow = (ROOT / ".github" / "workflows" / "dependency-review.yml").read_text(encoding="utf-8")
    global_allowlist = workflow.split("allow-licenses:", 1)[1].split("# Packages whitelisted by PURL:", 1)[0]

    assert "pkg:pypi/mmh3" in workflow
    assert "CC-BY-4.0" not in global_allowlist
    assert "bibliography metadata" in workflow
    assert "sdist declare MIT" in workflow


def test_dependency_review_keeps_caniuse_license_exception_package_scoped() -> None:
    """Browser compatibility data must not globally allow CC-BY software."""
    workflow = (ROOT / ".github" / "workflows" / "dependency-review.yml").read_text(encoding="utf-8")
    global_allowlist = workflow.split("allow-licenses:", 1)[1].split("# Packages whitelisted by PURL:", 1)[0]

    assert "pkg:npm/caniuse-lite" in workflow
    assert "CC-BY-4.0" not in global_allowlist
    assert "browser compatibility data" in workflow
    assert "build tooling" in workflow


def test_dependency_review_accepts_regex_declared_dual_license() -> None:
    """The regex wheel accurately declares its inherited CPython license."""
    workflow = (ROOT / ".github" / "workflows" / "dependency-review.yml").read_text(encoding="utf-8")
    global_allowlist = workflow.split("allow-licenses:", 1)[1].split("# Packages whitelisted by PURL:", 1)[0]

    assert "Apache-2.0" in global_allowlist
    assert "CNRI-Python" in global_allowlist
    assert "derived from CPython 2.6/3.1" in workflow


def test_alpine_installs_registry_and_commit_signing_tools() -> None:
    """The full musl suite executes jq and Node.js, including after bootstrap retries."""
    steps = _ci()["jobs"]["test-alpine"]["steps"]
    install = next(step for step in steps if step.get("name") == "Install build deps (Alpine)")
    commands = [line for line in install["run"].splitlines() if "apk add --no-cache" in line]
    assert commands
    assert all({"jq", "nodejs"} <= set(command.replace(";", " ").split()) for command in commands)


def test_pip_audit_reuses_only_proven_identical_dependency_inputs() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/pr-security-gate.yml").read_text())
    jobs = workflow["jobs"]
    assert "python_dependencies" in jobs["changes"]["outputs"]
    steps = jobs["pip-audit-pr"]["steps"]
    reuse = next(step for step in steps if step.get("name") == "Reuse audit for unchanged Python dependency inputs")
    base = next(step for step in steps if step.get("name") == "Run pip-audit on PR base for delta comparison")
    assert "github.event_name == 'pull_request'" in reuse["if"]
    assert "needs.changes.result == 'success'" in reuse["if"]
    assert "needs.changes.outputs.python_dependencies == 'false'" in reuse["if"]
    assert reuse["run"] == "cp audit.json base-audit.json"
    assert "needs.changes.result != 'success'" in base["if"]
    assert "needs.changes.outputs.python_dependencies != 'false'" in base["if"]
    assert "github.event.pull_request.base.sha" in base["run"]
    assert "github.base_ref" not in base["run"]
    evaluate = next(step for step in steps if step.get("name") == "Evaluate pip-audit gate")
    assert "--mode delta" in evaluate["run"] and "--mode strict" in evaluate["run"]


def test_codeql_skips_only_prose_image_pushes_and_preserves_required_pr_checks() -> None:
    from fnmatch import fnmatch

    workflow = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())
    triggers = workflow.get(True, workflow.get("on", {}))
    ignores = triggers["push"]["paths-ignore"]
    for path in ("README.md", "docs/operator.md", "docs/images/dashboard.png"):
        assert any(fnmatch(path, pattern) for pattern in ignores)
    # Mixed changes still trigger: code, dependency inputs and unknown files
    # must never match the prose/image-only exclusion list.
    for path in ("src/agent_bom/proxy.py", "docs/example.py", ".github/workflows/ci.yml", "uv.lock", "pyproject.toml", "new-input"):
        assert not any(fnmatch(path, pattern) for pattern in ignores)
    for event in ("pull_request", "merge_group"):
        assert "paths" not in triggers[event]
        assert "paths-ignore" not in triggers[event]
    assert "schedule" in triggers and "workflow_dispatch" in triggers
    assert set(workflow["jobs"]) == {"analyze-python", "analyze-actions"}


def test_keycloak_image_participates_in_dependency_maintenance() -> None:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    assert any(update["package-ecosystem"] == "docker" and update.get("directory") == "/deploy/keycloak" for update in config["updates"])


def test_postgres_contract_suites_are_arguments_to_one_pytest_invocation() -> None:
    arguments = _postgres_contract_suites()
    assert "tests/test_tenant_quota_store.py" in arguments
    assert "tests/test_jit_grant_tenant_boundary.py" in arguments
    assert "tests/test_identity_policy_tenant_boundary.py" in arguments
    assert "tests/test_findings_sql_read_contract.py" in arguments
    assert "tests/test_findings_sql_backfill.py" in arguments
    assert "tests/test_findings_current_sql_contract.py" in arguments
    assert "tests/test_jobs_tenant_key_contract.py" in arguments
    assert "tests/test_jobs_dispatch_postgres.py" in arguments


def test_ui_first_failure_diagnostics_survive_without_retries() -> None:
    job = _ci()["jobs"]["ui-e2e-shard"]
    steps = job["steps"]
    uploads = [step for step in steps if str(step.get("uses", "")).startswith("actions/upload-artifact@")]
    assert len(uploads) == 1, "Retain first-attempt browser failures before the runner disappears"
    upload = uploads[0]
    assert "failure()" in upload["if"] and "cancelled()" in upload["if"]
    assert upload["with"]["name"].endswith("-shard-${{ matrix.shard }}"), "each shard keeps its own diagnostics"
    assert steps.index(upload) > next(index for index, step in enumerate(steps) if step.get("name") == "UI E2E")
    assert upload["with"]["retention-days"] <= 3
    assert set(upload["with"]["path"].splitlines()) == {
        "ui/test-results/**/trace.zip",
        "ui/test-results/**/paint-budget.json",
        "ui/test-results/**/test-failed-*.png",
        "ui/test-results/**/error-context.md",
    }
    # Uploaded traces must stay within the public synthetic-fixture CI lane.
    e2e = next(step for step in steps if step.get("name") == "UI E2E")
    assert e2e["env"]["GRAPH_SCAN_ARTIFACT"] == ""
    assert "${{ secrets." not in yaml.safe_dump(job)
    config = (ROOT / "ui" / "playwright.config.ts").read_text()
    assert 'trace: "retain-on-failure"' in config
    assert 'screenshot: "only-on-failure"' in config


def test_action_classifier_includes_the_cyclonedx_dogfood_fixture() -> None:
    import re

    steps = _ci()["jobs"]["changes"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == "classify")
    pattern = re.search(r"grep -E '([^']+)' > /dev/null; then\n\s+action=true", script)
    assert pattern is not None
    for path in ("action.yml", "tests/fixtures/test-sbom.cdx.json", "tests/fixtures/test-policy.json"):
        assert re.search(pattern[1], path), path
    assert not re.search(pattern[1], "docs/readme.md")


def test_api_image_builds_before_merge_when_its_inputs_change() -> None:
    """A Dockerfile pin that no longer resolves must fail a PR, not the post-merge multi-arch build."""
    import re

    jobs = _ci()["jobs"]
    script = next(step["run"] for step in jobs["changes"]["steps"] if step.get("id") == "classify")
    pattern = re.search(r"grep -E '([^']+)' > /dev/null; then\n\s+api_image=true", script)
    assert pattern is not None
    for path in ("Dockerfile", ".dockerignore", "pyproject.toml", "uv.lock", ".github/workflows/ci.yml"):
        assert re.search(pattern[1], path), path
    for path in ("deploy/docker/Dockerfile.mcp", "docs/Dockerfile.md", "src/agent_bom/cli/main.py"):
        assert not re.search(pattern[1], path), path
    run = "\n".join(step.get("run", "") for step in jobs["api-image"]["steps"])
    assert "docker build -t agent-bom-api:ci ." in run
    assert '!= "0"' in run
    for event in ("pull_request", "merge_group", "workflow_dispatch"):
        assert _evaluate(jobs["api-image"]["if"], event, {**_outputs("false", proven=""), "api_image": "true"})
        assert not _evaluate(jobs["api-image"]["if"], event, {**_outputs("false", proven=""), "api_image": "false"})


def test_every_main_push_proves_all_release_ui_lanes_once():
    """A queue-proven push reuses the merge group's UI proof; any other main push runs every UI lane."""
    for name in ("ui", "ui-export", "ui-e2e", "ui-e2e-shard", "ui-container-smoke"):
        condition = _ci()["jobs"][name]["if"]
        assert "github.event_name == 'push'" in condition
        assert "github.ref == 'refs/heads/main'" in condition
        assert QUEUE_GUARD in condition


def test_endpoint_qualification_runs_natively_and_retains_failed_receipts():
    import re

    jobs = _ci()["jobs"]
    script = next(step["run"] for step in jobs["changes"]["steps"] if step.get("id") == "classify")
    pattern = re.search(r"grep -E '([^']+)' > /dev/null; then\n\s+endpoint=true", script)
    assert pattern is not None
    for path in ("src/agent_bom/endpoint/inventory.py", "scripts/qualify_endpoint_collectors.py", "tests/test_endpoint_inventory.py"):
        assert re.search(pattern[1], path), path
    job = jobs["endpoint-packaging"]
    assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest", "windows-2022"}
    qualification = next(step for step in job["steps"] if "qualify_endpoint_collectors.py" in step.get("run", ""))
    assert not qualification.get("continue-on-error", False)
    artifact = next(step for step in job["steps"] if step.get("with", {}).get("name", "").startswith("endpoint-qualification-"))
    assert artifact["if"] == "always()"
    assert artifact["with"]["path"] == qualification["env"]["QUALIFICATION_OUTPUT"]
    assert artifact["with"]["if-no-files-found"] == "error"


def test_compatibility_lanes_follow_paths_on_prs_and_fail_closed() -> None:
    from types import SimpleNamespace

    jobs = _ci()["jobs"]
    # PRs gate musl on alpine_pr (dependency/build/workflow inputs); main pushes on alpine.
    for name, flag in (("test-alpine", {"pull_request": "alpine_pr", "push": "alpine"}), ("ui-e2e", {"pull_request": "ui", "push": "ui"})):
        condition = " ".join(jobs[name]["if"].split()).replace("!cancelled()", "True")
        condition = condition.replace("&&", "and").replace("||", "or")
        for event in ("pull_request", "push", "schedule", "workflow_dispatch", "merge_group"):
            for result in ("success", "failure", "skipped"):
                for changed in ("true", "false"):
                    outputs = {
                        "prose_only": "",
                        "alpine": "false",
                        "alpine_full": "false",
                        "alpine_pr": "false",
                        "ui": "false",
                        "queue_proven": "",
                    }
                    outputs[flag.get(event, "ui")] = changed
                    context = {
                        "github": SimpleNamespace(event_name=event, ref="refs/heads/main"),
                        "needs": SimpleNamespace(changes=SimpleNamespace(result=result, outputs=SimpleNamespace(**outputs))),
                    }
                    expected = event not in ("pull_request", "push") or result != "success" or changed == "true"
                    if name == "ui-e2e" and event == "push":
                        expected = True
                    assert eval(condition, {"__builtins__": {}}, context) == expected, (name, event, result, changed)


def test_ci_and_ui_setup_changes_exercise_ui_validation() -> None:
    import re

    script = next(step["run"] for step in _ci()["jobs"]["changes"]["steps"] if step.get("id") == "classify")
    pattern = re.search(r"grep -E '([^']+)' > /dev/null; then\n\s+ui=true", script)
    assert pattern is not None
    for path in (".github/workflows/ci.yml", ".github/actions/setup-ui/action.yml", "ui/e2e/explore.spec.ts"):
        assert re.search(pattern[1], path), path
    assert not re.search(pattern[1], "docs/operator.md")


def test_required_context_rejects_missing_or_failed_compatibility_proof() -> None:
    import os
    import subprocess

    job = _ci()["jobs"]["test"]
    assert {"test-alpine", "ui-e2e", "mcp-images", "api-image"} <= set(job["needs"])
    step = job["steps"][0]
    base = {**os.environ, "CORE_RESULT": "success", "DOCKER_RESULT": "skipped", "DOCKER_REQUIRED": "false"}
    for required in ("true", "false"):
        for outcome in ("success", "skipped", "failure", "cancelled"):
            for lane in ("ALPINE", "UI_E2E", "UI_UNIT", "MCP_IMAGES", "API_IMAGE"):
                env = {
                    **base,
                    "ALPINE_REQUIRED": "false",
                    "ALPINE_RESULT": "skipped",
                    "UI_E2E_REQUIRED": "false",
                    "UI_E2E_RESULT": "skipped",
                    "UI_UNIT_REQUIRED": "false",
                    "UI_UNIT_RESULT": "skipped",
                    "MCP_IMAGES_REQUIRED": "false",
                    "MCP_IMAGES_RESULT": "skipped",
                    "API_IMAGE_REQUIRED": "false",
                    "API_IMAGE_RESULT": "skipped",
                    f"{lane}_REQUIRED": required,
                    f"{lane}_RESULT": outcome,
                }
                result = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True)
                expected = outcome == "success" or (outcome == "skipped" and required == "false")
                assert (result.returncode == 0) == expected, (lane, required, outcome)


def test_changed_domain_smoke_distributes_large_test_modules_between_workers() -> None:
    job = _ci()["jobs"]["test-smoke"]
    command = next(step["run"] for step in job["steps"] if step.get("name") == "Run affected tests and contract smoke")
    assert '-n "$WORKERS" --dist worksteal' in command
    assert "-v --tb=short" in command


def test_changed_domain_smoke_shards_keep_every_selected_test_required() -> None:
    jobs = _ci()["jobs"]
    smoke = jobs["test-smoke"]
    assert smoke["strategy"]["fail-fast"] is False
    assert "needs.changes.outputs.affected_shards" in smoke["strategy"]["matrix"]["shard"]
    command = next(step["run"] for step in smoke["steps"] if step.get("name") == "Run affected tests and contract smoke")
    assert (
        'scripts/pytest_ci_plan.py shard --index "${{ matrix.shard }}" --total "${{ strategy.job-total }}" --files "${TESTS[@]}"'
    ) in command
    assert 'if [ "${#TESTS[@]}" -eq 0 ]' in command
    assert '[ -z "${TESTS[0]}" ]' in command
    assert "test-smoke" in jobs["test-core"]["needs"]
    assert "test-core" in jobs["test"]["needs"]
    gate = next(step for step in jobs["test-core"]["steps"] if step.get("name") == "Require every applicable correctness lane")
    assert gate["env"]["SMOKE_RESULT"] == "${{ needs.test-smoke.result }}"
    assert 'require "Affected tests and contract smoke" "$SMOKE_RESULT"' in gate["run"]


def test_pr_and_queue_require_identical_python_proof() -> None:
    assert set(_EVENT_PROOF["pull_request"]) == set(_EVENT_PROOF["merge_group"])
    full = {
        "POSTGRES_REQUIRED": "false",
        "GRAPH_RESULT": "success",
        "OUTPUT_SCALE_RESULT": "success",
        "SDK_SMOKE_RESULT": "success",
    }
    for smoke in ("success", "skipped", "failure", "cancelled"):
        for shard in ("success", "skipped", "failure", "cancelled"):
            expected = smoke in ("success", "skipped") and shard == "success"
            for event in ("pull_request", "merge_group"):
                outcome = _run_correctness_gate(event, {**full, "SMOKE_RESULT": smoke, "SHARD_RESULT": shard})
                assert outcome == expected, (event, smoke, shard)
    for event in ("schedule", "workflow_dispatch"):
        proof = dict.fromkeys(_EVENT_PROOF[event], "success")
        assert not _run_correctness_gate(event, {**proof, "SMOKE_RESULT": "skipped"}), event
    # A main push proves the full shards (or reuses the queue's), never the affected subset.
    for event in ("push", "push_unproven"):
        proof = dict.fromkeys(_EVENT_PROOF[event], "success")
        assert _run_correctness_gate(event, {**proof, "SMOKE_RESULT": "skipped"}), event
    unproven = dict.fromkeys(_EVENT_PROOF["push_unproven"], "success")
    assert not _run_correctness_gate("push_unproven", {**unproven, "SHARD_RESULT": "skipped"})


def test_smoke_and_full_shards_are_complementary_on_merge_gating_events() -> None:
    """Exactly one Python lane runs per PR, merge group or unproven push; a queue-proven push runs neither."""
    from types import SimpleNamespace

    jobs = _ci()["jobs"]

    def _condition(name: str) -> str:
        expression = jobs[name]["if"].removeprefix("${{").removesuffix("}}").strip()
        expression = expression.replace("!cancelled()", "True").replace("!(", "not (")
        return expression.replace("&&", "and").replace("||", "or")

    smoke, shard = _condition("test-smoke"), _condition("test-shard")
    for event in ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch"):
        for result in ("success", "failure", "skipped"):
            for full in ("true", "false", ""):
                for proven in ("true", "false", ""):
                    outputs = SimpleNamespace(prose_only="", full_python=full, queue_proven=proven if event == "push" else "")
                    context = {
                        "github": SimpleNamespace(event_name=event),
                        "needs": SimpleNamespace(changes=SimpleNamespace(result=result, outputs=outputs)),
                    }
                    runs_smoke = eval(smoke, {"__builtins__": {}}, context)
                    runs_shard = eval(shard, {"__builtins__": {}}, context)
                    if event == "push" and proven == "true":
                        assert not runs_shard and not runs_smoke, (event, result, full)
                    elif event in ("pull_request", "merge_group", "push"):
                        assert runs_shard and not runs_smoke, (event, result, full, proven)
                    else:
                        assert runs_smoke and not runs_shard, (event, result, full)


def test_full_shards_cover_everything_the_skipped_smoke_proved() -> None:
    """Skipping smoke must not drop its extras, guards or contract modules."""
    jobs = _ci()["jobs"]
    smoke, shard = jobs["test-smoke"], jobs["test-shard"]

    def _extras(job: dict) -> set[str]:
        install = next(step["run"] for step in job["steps"] if step.get("name") == "Install dependencies")
        return {part.split()[0] for part in install.split("--extra ")[1:]}

    assert _extras(smoke) <= _extras(shard)
    smoke_guards = {step["name"]: step for step in smoke["steps"] if step.get("name", "").startswith(("Graph accuracy", "DCM scanner"))}
    shard_guards = {step["name"]: step for step in shard["steps"] if step.get("name", "").startswith(("Graph accuracy", "DCM scanner"))}
    assert set(smoke_guards) == set(shard_guards) and len(smoke_guards) == 2
    for name, step in shard_guards.items():
        assert step["run"] == smoke_guards[name]["run"], name
        assert "matrix.shard == 0" in step["if"], name
        assert "needs.changes.outputs.python == 'true'" in step["if"], name
        assert "needs.changes.result != 'success'" in step["if"], name


def test_correctness_pytest_lanes_use_every_runner_core() -> None:
    """Workers come from the CPU/memory-aware helper, never a fixed two."""
    jobs = _ci()["jobs"]
    runs = [
        next(step["run"] for step in jobs["test-smoke"]["steps"] if step.get("name") == "Run affected tests and contract smoke"),
        next(step["run"] for step in jobs["test-shard"]["steps"] if step.get("name") == SHARD_STEP),
        next(step["run"] for step in _full()["jobs"]["test-main"]["steps"] if step.get("name") == "Run full correctness suite"),
    ]
    for run in runs:
        assert 'WORKERS=$(uv run python scripts/ci_pytest_workers.py "${TESTS[@]}")' in run
        assert run.index("WORKERS=$(") < run.index("uv run pytest ")
        lines = [line for line in run.splitlines() if "uv run pytest " in line]
        assert lines
        for line in lines:
            dist = '"$DIST"' if "ci_pytest_workers.py --distribution" in run else "worksteal"
            assert f'-n "$WORKERS" --dist {dist}' in line, line
            assert "-n 2" not in line, line


def test_optional_correctness_lanes_require_success_when_selected() -> None:
    proof = dict.fromkeys(_EVENT_PROOF["pull_request"], "success")
    for required in ("true", "false", ""):
        for result in ("success", "skipped", "failure", "cancelled"):
            outcomes = {**proof, "POSTGRES_REQUIRED": required, "POSTGRES_RESULT": result}
            expected = result == "success" or (result == "skipped" and required == "false")
            assert _run_correctness_gate("pull_request", outcomes) == expected, (required, result)
    for result in ("success", "skipped", "failure", "cancelled"):
        outcomes = {**proof, "SMOKE_RESULT": "success", "SHARD_RESULT": result}
        assert _run_correctness_gate("pull_request", outcomes) == (result == "success"), result


def test_full_and_postgres_conditions_fail_closed_on_missing_flags() -> None:
    from types import SimpleNamespace

    for name, flag in (("postgres-integration", "postgres"),):
        condition = _ci()["jobs"][name]["if"].removeprefix("${{").removesuffix("}}").strip()
        condition = condition.replace("!cancelled()", "True").replace("&&", "and").replace("||", "or")
        for result in ("success", "failure", "skipped"):
            for changed in ("true", "false", ""):
                outputs = SimpleNamespace(**{flag: changed, "queue_proven": "", "prose_only": ""})
                context = {
                    "github": SimpleNamespace(event_name="pull_request"),
                    "needs": SimpleNamespace(changes=SimpleNamespace(result=result, outputs=outputs)),
                }
                assert eval(condition, {"__builtins__": {}}, context) == (result != "success" or changed != "false")


def test_ui_container_and_duplicate_smoke_guards_are_conditional() -> None:
    jobs = _ci()["jobs"]
    container = jobs["ui-container-smoke"]
    assert "needs.changes.outputs.ui_container != 'false'" in container["if"]
    assert "github.event_name != 'pull_request'" in container["if"]
    for step in jobs["test-smoke"]["steps"]:
        if step.get("name", "").startswith(("Graph accuracy", "DCM scanner")):
            assert "matrix.shard == 0" in step["if"]


def test_changed_domain_selector_failure_is_not_hidden_by_process_substitution() -> None:
    run = next(step["run"] for step in _ci()["jobs"]["test-smoke"]["steps"] if step.get("name") == "Run affected tests and contract smoke")
    assert "AFFECTED_SELECTION=$(uv run python scripts/pytest_ci_affected.py" in run
    assert "mapfile -t TARGETED < <(" not in run


def test_workflow_classifier_combines_writer_and_shared_input_routing(tmp_path) -> None:
    import os
    import re
    import subprocess

    script = next(step["run"] for step in _ci()["jobs"]["changes"]["steps"] if step.get("id") == "classify")
    script = script.replace("${{ github.event_name }}", "pull_request")
    script = re.sub(r"\$\{\{.*?\}\}", "fixture-sha", script)
    script = (
        'git() { if [ "$2" = --no-renames ]; then printf "%s\\0" "$TEST_CHANGED_PATHS"; else printf "%s\\n" "$TEST_CHANGED_PATHS"; fi; }\n'
    ) + script
    for paths, expected in (
        ("README.md", {"full_python": "false", "postgres": "false", "ui": "false"}),
        ("ui/app/page.tsx", {"full_python": "false", "postgres": "false", "ui": "true", "ui_container": "false"}),
        ("ui/Dockerfile", {"ui": "true", "ui_container": "true"}),
        ("src/agent_bom/cloud/side_scan_lifecycle.py", {"postgres": "true"}),
        ("src/agent_bom/models.py", {"full_python": "true", "postgres": "true"}),
        ("scripts/pytest_ci_plan.py", {"full_python": "true"}),
        ("new-surface/unknown.data", {"full_python": "true", "postgres": "true", "ui": "true"}),
    ):
        output = tmp_path / "outputs"
        output.write_text("")
        env = {
            **os.environ,
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            "TEST_CHANGED_PATHS": paths,
            "GITHUB_SHA": "fixture-sha",
        }
        subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, check=True, capture_output=True, text=True)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        for key, value in expected.items():
            assert values[key] == value, (paths, key, values)
        jobs = _ci()["jobs"]
        # Resolve job outputs, including the PR overrides, even for docs-only diffs.
        for name, expression in jobs["changes"]["outputs"].items():
            if name in {"affected_shards", "queue_proven"}:
                continue
            source = f"steps.classify.outputs.{name}"
            assert source in expression
            if "github.event_name" in expression:
                forced = "false" if name == "docs_only" else "true"
                assert expression == "${{ github.event_name == 'pull_request' && '" + forced + "' || " + source + " }}"
                values[name] = forced
        values["queue_proven"] = ""
        for job in (*QUEUE_LANES, "api-image", "test-alpine", "ui-product-proof"):
            required = {"security", "lint", "build", "ui", "ui-e2e", "version-check"}
            assert _evaluate(jobs[job]["if"], "pull_request", values) == (paths != "README.md" or job in required), (paths, job)
        assert _evaluate(jobs["test-smoke"]["if"], "pull_request", values) == (paths == "README.md")
        assert values["docs_only"] == "false"


def test_merge_group_full_suite_runs_in_eighteen_balanced_shards() -> None:
    job = _ci()["jobs"]["test-shard"]
    assert "github.event_name == 'merge_group'" in job["if"]
    assert job["strategy"]["matrix"]["shard"] == list(range(18))
    run = next(step["run"] for step in job["steps"] if step.get("name") == "Run full correctness shard")
    assert 'scripts/pytest_ci_plan.py shard --index "${{ matrix.shard }}" --total "${{ strategy.job-total }}"' in run
    # The shard collects the test root once; the selection plugin keeps exactly its modules.
    assert 'mapfile -t TESTS < "$SELECTION"' in run
    pytest_line = next(line for line in run.splitlines() if "uv run pytest " in line)
    assert pytest_line.lstrip().startswith('AGENT_BOM_PYTEST_SELECTION="$SELECTION" uv run pytest tests ')


def test_main_matrix_partitions_each_interpreter_and_retains_coverage_artifacts() -> None:
    job = _full()["jobs"]["test-main"]
    total = int(_full()["env"]["FULL_SHARDS"])
    assert total == 24
    assert job["strategy"]["matrix"]["shard"] == list(range(total))
    run = next(step["run"] for step in job["steps"] if step.get("name") == "Run full correctness suite")
    assert 'scripts/pytest_ci_plan.py shard --index "${{ matrix.shard }}" --total "$FULL_SHARDS"' in run
    assert '"${TESTS[@]}"' in run
    assert 'if [ "${#TESTS[@]}" -eq 0 ]; then' in run
    assert "--cov-report= --cov-fail-under=0" in run
    upload = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/upload-artifact@"))
    assert upload["if"] == "matrix.python-version == '3.11'"
    assert upload["with"]["include-hidden-files"] is True
    assert upload["with"]["if-no-files-found"] == "error"
    assert "${{ matrix.shard }}" in upload["with"]["name"]
    assert "${{ github.run_attempt }}" in upload["with"]["name"]
    assert not upload["with"].get("overwrite", False)


def test_main_coverage_cannot_be_skipped_or_lower_the_combined_floor() -> None:
    """The coverage floor lives in the reusable matrix, so its caller's result includes it."""
    coverage = _full()["jobs"]["test-coverage"]
    assert coverage["name"] == "Combined Python coverage"
    assert coverage["needs"] == "test-main"
    assert coverage["if"] == "${{ !cancelled() && needs.test-main.result == 'success' }}"
    run = next(step["run"] for step in coverage["steps"] if step.get("name") == "Require complete combined coverage")
    assert "scripts/combine_ci_coverage.py" in run
    assert '--shards "$FULL_SHARDS"' in run
    assert '"${{ github.run_attempt }}"' in run
    jobs = _ci()["jobs"]
    assert "test-main" in jobs["test-core"]["needs"]
    assert jobs["test-core"]["steps"][0]["env"]["MAIN_RESULT"] == "${{ needs.test-main.result }}"
    assert "COVERAGE_RESULT" not in jobs["test-core"]["steps"][0]["env"]


def test_lockfile_only_ui_advisory_has_no_dependency_install() -> None:
    steps = _ci()["jobs"]["security"]["steps"]
    audit = next(step for step in steps if step.get("name") == "npm bulk advisory gate (ui/ transitive deps)")
    assert "check_npm_advisories.py" in audit["run"]
    assert "npm ci" not in audit["run"]
    assert "npm config" not in audit["run"]


def test_main_has_one_blocking_installed_dependency_scan_plus_nightly_alerts() -> None:
    gate = yaml.safe_load((ROOT / ".github/workflows/pr-security-gate.yml").read_text())
    post = yaml.safe_load((ROOT / ".github/workflows/post-merge-self-scan.yml").read_text())
    assert "push" in gate[True]
    assert "--fail-on-severity high" in next(s["run"] for s in gate["jobs"]["self-scan-pr"]["steps"] if s.get("id") == "self_scan")
    assert post["jobs"]["self-dep-scan"]["if"] == "github.event_name != 'push'"
    assert "schedule" in post[True] and "workflow_dispatch" in post[True]
    # Source analysis and release SBOMs are distinct evidence, retained on push.
    assert "if" not in post["jobs"]["self-sast-scan"]
    assert "if" not in post["jobs"]["generate-sbom"]


def test_superseding_main_keeps_paths_from_unverified_commits(tmp_path) -> None:
    import os
    import re
    import subprocess

    step = next(step for step in _ci()["jobs"]["changes"]["steps"] if step.get("id") == "classify")
    script = step["run"].replace("${{ github.event_name }}", "push")
    script = re.sub(r"\$\{\{.*?\}\}", "fixture-sha", script)
    # The immediately preceding push touched only docs; the last green ancestor
    # also includes an endpoint packaging edit whose run was superseded.
    script = (
        """
gh() { if [ "$API_FAIL" = 1 ]; then return 1; else printf '%s\\n' "$GREEN_SHA"; fi; }
git() {
  case "$1" in
    merge-base) test "$ANCESTOR" = 1 ;;
    diff) test "$3" = "$GREEN_SHA" && printf '%s\\n' README.md deploy/endpoints/linux/install.sh ;;
    ls-files)
      printf '%s\\n' README.md pyproject.toml ui/Dockerfile deploy/endpoints/linux/install.sh
      for ((i=0; i<5000; i++)); do printf 'unknown/long-path-to-force-a-full-pipe-%s.txt\\n' "$i"; done ;;
    *) return 1 ;;
  esac
}
"""
        + script
    )
    for api_fail, ancestor in [("0", "1"), ("1", "1"), ("0", "0")]:
        output = tmp_path / "output"
        output.write_text("")
        env = {
            **os.environ,
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            "GITHUB_EVENT_NAME": "pull_request",  # Simulate the outer PR runner hosting this push fixture.
            "GITHUB_SHA": "b" * 40,
            "GITHUB_REPOSITORY": "fixture/repo",
            "GREEN_SHA": "a" * 40,
            "API_FAIL": api_fail,
            "ANCESTOR": ancestor,
        }
        run = subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, text=True, capture_output=True)
        assert run.returncode == 0, run.stderr
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert values["endpoint"] == "true"
        assert values["docs_only"] == "false"
        if api_fail == "1" or ancestor == "0":
            assert values["alpine_full"] == "true"
            assert values["full_python"] == "true"
            assert values["ui"] == "true"


def test_extras_audit_skips_only_proven_unchanged_dependency_inputs() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/extras-audit.yml").read_text())
    job = workflow["jobs"]["audit-extras"]
    assert job["needs"] == "changes"
    assert "github.event_name != 'pull_request'" in job["if"]
    assert "needs.changes.result != 'success'" in job["if"]
    assert "needs.changes.outputs.python_dependencies != 'false'" in job["if"]
    changes = workflow["jobs"]["changes"]
    assert any(s.get("with", {}).get("fetch-depth") == 0 for s in changes["steps"])
    script = next(s["run"] for s in changes["steps"] if s.get("id") == "classify")
    assert "git merge-base" in script
    assert "classify_ci_changes.py --base-ref" in script
    assert "--head-ref" in script
    assert "scripts/classify_ci_changes.py" in workflow[True]["pull_request"]["paths"]
    install = next(s["run"] for s in job["steps"] if s.get("name") == "Install selected extras")
    assert "uv sync --frozen" in install


UI_E2E_SHARDS = 12


def test_full_browser_plan_includes_the_graph_and_route_regression_specs() -> None:
    job = _ci()["jobs"]["ui-standalone"]
    command = next(step["run"] for step in job["steps"] if step.get("name") == "UI production build")
    assert f"node scripts/e2e-shard-plan.mjs --check {UI_E2E_SHARDS} --json" in command
    assert 'wait "$planner"' in command
    assert job["outputs"]["browser_plan"] == "${{ steps.build.outputs.browser_plan }}"
    for name in (
        "route-catalog-smoke",
        "route-catalog-accessibility",
        "lineage-graph-readability",
        "graph-efficient-workspace",
        "graph-real-topology",
        "graph-service-identity",
        "graph-readable-layout",
        "graph-investigation-scenarios",
        "jobs-workflow",
        "graph-paint-budget",
    ):
        assert (ROOT / "ui" / "e2e" / f"{name}.spec.ts").is_file()


def test_release_ui_context_aggregates_every_playwright_shard() -> None:
    """The required job name survives; the browser suite is split by --shard."""
    from scripts.check_release_main_ci import REQUIRED_UI_JOBS

    jobs = _ci()["jobs"]
    gate, shard, container = jobs["ui-e2e"], jobs["ui-e2e-shard"], jobs["ui-container-smoke"]
    assert gate["name"] == "UI E2E and container smoke"
    assert gate["name"] in REQUIRED_UI_JOBS
    assert {"changes", "ui-e2e-shard", "ui-container-smoke"} <= set(gate["needs"])
    assert _evaluate(shard["if"], "pull_request", {"queue_proven": ""})
    # Only verified Markdown PRs and queue-proven main pushes may omit the browser plan.
    assert "needs.changes" not in shard["if"].replace(QUEUE_GUARD, "").replace(PRODUCT, "")
    assert container["if"].replace(PRODUCT + " && ", "").startswith(gate["if"].rstrip())
    assert shard["strategy"]["fail-fast"] is False
    assert shard["strategy"]["matrix"]["shard"] == list(range(1, UI_E2E_SHARDS + 1))
    assert shard["name"] == f"UI E2E shard (${{{{ matrix.shard }}}}/{UI_E2E_SHARDS})"
    e2e = next(step for step in shard["steps"] if step.get("name") == "UI E2E")
    # Duration-balanced shards: the plan is checked for exact coverage, an empty plan fails
    # (Playwright runs the whole suite when given no locations), and only planned locations run.
    run = e2e["run"]
    assert "--check" not in run
    assert e2e["env"]["E2E_PLAN"] == "${{ needs.ui-standalone.outputs.browser_plan }}"
    assert "--from-plan" in run
    assert f"node scripts/e2e-shard-plan.mjs --shard ${{{{ matrix.shard }}}}/{UI_E2E_SHARDS}" in run
    assert 'test "${#LOCATIONS[@]}" -gt 0' in run
    assert run.strip().endswith('node ../scripts/ui-shard-watchdog.cjs "${LOCATIONS[@]}"')
    assert any(step.get("run") == "node --test scripts/ui-shard-watchdog.test.cjs" for step in jobs["ui"]["steps"])
    supervisor = (ROOT / "scripts/ui-shard-watchdog.cjs").read_text()
    assert '"npm", "run", "test:e2e", "--", "--fully-parallel"' in supervisor
    assert "...locations" in supervisor
    assert "--shard=" not in run
    names = [step.get("name") for step in shard["steps"]]
    assert names.index("Restore verified dashboard") < names.index("UI E2E")
    assert "UI container smoke test" not in names
    producer = [step.get("name") for step in jobs["ui-standalone"]["steps"]]
    assert producer.index("UI production build") < producer.index("UI bundle budget")
    assert [step.get("name") for step in container["steps"]].count("UI container smoke test") == 1


def test_ui_e2e_gate_fails_on_any_failed_or_missing_required_lane() -> None:
    import os
    import subprocess

    step = _ci()["jobs"]["ui-e2e"]["steps"][0]
    assert step["env"]["SHARD_RESULT"] == "${{ needs.ui-e2e-shard.result }}"
    assert step["env"]["CONTAINER_RESULT"] == "${{ needs.ui-container-smoke.result }}"
    assert step["env"]["SHARD_REQUIRED"] == "${{ " + PRODUCT + " }}"
    outcomes = ("success", "skipped", "failure", "cancelled")
    others = {"SHARD_RESULT": "skipped", "SHARD_REQUIRED": "false"}
    others |= {"CONTAINER_RESULT": "skipped", "CONTAINER_REQUIRED": "false", "PROOF_RESULT": "success", "PROOF_REQUIRED": "true"}
    for lane in ("SHARD", "PROOF", "CONTAINER"):
        for required in ("true", "false", ""):
            for outcome in outcomes:
                env = {**os.environ, **others, f"{lane}_REQUIRED": required, f"{lane}_RESULT": outcome}
                passed = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True).returncode == 0
                expected = outcome == "success" or (outcome == "skipped" and required == "false")
                assert passed == expected, (lane, required, outcome)


def test_container_smoke_condition_matches_the_gate_requirement() -> None:
    """The container job runs exactly when the gate requires its success."""
    from types import SimpleNamespace

    jobs = _ci()["jobs"]

    def _python(expression: str) -> str:
        expression = " ".join(expression.removeprefix("${{").removesuffix("}}").split()).replace("!cancelled()", "True")
        return expression.replace("&&", "and").replace("||", "or")

    runs = _python(jobs["ui-container-smoke"]["if"])
    gate_runs = _python(jobs["ui-e2e"]["if"])
    required = _python(jobs["ui-e2e"]["steps"][0]["env"]["CONTAINER_REQUIRED"])
    for event in ("pull_request", "push", "schedule", "workflow_dispatch", "merge_group"):
        for result in ("success", "failure", "skipped"):
            for ui in ("true", "false"):
                for container in ("true", "false", ""):
                    for proven in ("true", "false", "") if event == "push" else ("",):
                        outputs = SimpleNamespace(prose_only="", ui=ui, ui_container=container, queue_proven=proven)
                        context = {
                            "github": SimpleNamespace(event_name=event, ref="refs/heads/main"),
                            "needs": SimpleNamespace(changes=SimpleNamespace(result=result, outputs=outputs)),
                        }
                        scope = {"__builtins__": {}}
                        if eval(gate_runs, scope, context):
                            assert eval(runs, scope, context) == eval(required, scope, context), (event, result, ui, container)
                        else:
                            assert not eval(runs, scope, context)


def test_playwright_shards_partition_the_browser_suite_evenly() -> None:
    """The largest spec runs in parallel mode, so no shard holds one giant group."""
    spec = (ROOT / "ui" / "e2e" / "security-graph-cockpit.spec.ts").read_text(encoding="utf-8")
    assert 'test.describe.configure({ mode: "parallel" });' in spec


def test_lock_refresh_covers_the_python_sdk_lock() -> None:
    assert (ROOT / "sdks" / "python" / "uv.lock").is_file()
    lock_refresh = yaml.safe_load((ROOT / ".github" / "workflows" / "uv-lock-upgrade.yml").read_text())
    runs = "\n".join(step.get("run", "") for step in lock_refresh["jobs"]["upgrade"]["steps"])
    assert "uv lock --upgrade --project sdks/python" in runs
    assert "git add uv.lock sdks/python/uv.lock" in runs


# Lanes the merge group runs on the exact commit the queue then pushes to main.
QUEUE_LANES = (
    "security",
    "lint",
    "build",
    "ui-unit",
    "ui",
    "ui-export",
    "ui-e2e-shard",
    "ui-standalone",
    "html-report-browser",
    "ui-container-smoke",
    "ui-e2e",
    "endpoint-packaging",
    "graph-performance",
    "output-scale-performance",
    "sdk-import-smoke",
    "postgres-integration",
    "version-check",
    "native-image",
    "mcp-images",
    "action-dogfood",
    "test-shard",
)
_CLASSIFIER_OUTPUTS = (
    "action",
    "alpine",
    "alpine_full",
    "alpine_pr",
    "api_image",
    "compose",
    "docs",
    "docs_only",
    "endpoint",
    "full_python",
    "graph_performance",
    "helm",
    "html_report",
    "mcp_images",
    "native_image",
    "postgres",
    "python",
    "ui",
    "ui_container",
)


def _evaluate(
    expression: str, event: str, outputs: dict[str, str], *, result: str = "success", needs: dict[str, str] | None = None
) -> bool:
    import re
    from types import SimpleNamespace

    text = " ".join(str(expression).strip().removeprefix("${{").removesuffix("}}").split())
    text = text.replace("!cancelled()", "True").replace("!(", "not (")
    text = re.sub(r"needs\.([a-z0-9-]+)\.", lambda match: "needs." + match[1].replace("-", "_") + ".", text)
    text = text.replace("&&", " and ").replace("||", " or ")
    outputs = {"prose_only": "", **outputs}
    jobs = {name.replace("-", "_"): SimpleNamespace(result=value) for name, value in (needs or {}).items()}
    context = {
        "github": SimpleNamespace(event_name=event, ref="refs/heads/main"),
        "needs": SimpleNamespace(changes=SimpleNamespace(result=result, outputs=SimpleNamespace(**outputs)), **jobs),
    }
    return bool(eval(text, {"__builtins__": {}}, context))


def _outputs(flag: str, *, proven: str) -> dict[str, str]:
    return {**dict.fromkeys(_CLASSIFIER_OUTPUTS, flag), "queue_proven": proven}


def test_queue_proven_main_push_skips_every_lane_the_merge_group_ran() -> None:
    """The queue pushes the commit its merge-group run tested; the push must not test it again."""
    jobs = _ci()["jobs"]
    for name in QUEUE_LANES:
        assert QUEUE_GUARD in jobs[name]["if"], name
        for flag in ("true", "false", ""):
            for result in ("success", "failure", "skipped"):
                assert not _evaluate(jobs[name]["if"], "push", _outputs(flag, proven="true"), result=result), (name, flag, result)
    assert not _evaluate(jobs["test-main"]["if"], "push", _outputs("true", proven="false"))


def test_queue_guard_never_changes_pull_request_merge_group_or_nightly_routing() -> None:
    """``queue_proven`` is only ever set on push; an empty output keeps every other event's lanes."""
    jobs = _ci()["jobs"]
    for name in QUEUE_LANES:
        unguarded = jobs[name]["if"].replace(QUEUE_GUARD + " && ", "").replace(" && " + QUEUE_GUARD, "")
        for event in ("pull_request", "merge_group", "schedule", "workflow_dispatch", "push"):
            for flag in ("true", "false", ""):
                for result in ("success", "failure", "skipped"):
                    outputs = _outputs(flag, proven="")
                    expected = _evaluate(unguarded, event, outputs, result=result)
                    assert _evaluate(jobs[name]["if"], event, outputs, result=result) == expected, (name, event, flag, result)


def test_queue_proven_main_push_keeps_only_post_merge_lanes() -> None:
    """Docker (multi-arch) and the full musl suite are the lanes a merge group never runs."""
    jobs = _ci()["jobs"]
    proven = _outputs("false", proven="true")
    docker_needs = {"security": "skipped", "lint": "skipped", "test-core": "success"}
    assert _evaluate(jobs["docker"]["if"], "push", proven, needs=docker_needs)
    for failed in ({"security": "failure"}, {"lint": "cancelled"}, {"test-core": "failure"}):
        assert not _evaluate(jobs["docker"]["if"], "push", proven, needs={**docker_needs, **failed}), failed
    # Without queue proof the security and lint jobs must have run and passed.
    assert not _evaluate(jobs["docker"]["if"], "push", _outputs("false", proven="false"), needs=docker_needs)
    alpine = jobs["test-alpine"]["if"]
    assert _evaluate(alpine, "push", {**proven, "alpine": "true", "alpine_full": "true"})
    assert not _evaluate(alpine, "push", {**proven, "alpine": "true", "alpine_full": "false"})
    assert _evaluate(alpine, "push", {**_outputs("false", proven="false"), "alpine": "true"})
    for name in ("changes", "test-core", "test"):
        assert QUEUE_GUARD not in str(jobs[name].get("if", "")), name


def test_required_aggregator_expects_exactly_the_lanes_that_run() -> None:
    """``Test (Python 3.13)`` requires a lane exactly when its job condition selects it."""
    jobs = _ci()["jobs"]
    env = jobs["test"]["steps"][0]["env"]
    for lane, job in (("ALPINE", "test-alpine"), ("UI_E2E", "ui-e2e"), ("MCP_IMAGES", "mcp-images"), ("API_IMAGE", "api-image")):
        for event in ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch"):
            for flag in ("true", "false", ""):
                for proven in ("true", "false", ""):
                    for result in ("success", "failure", "skipped"):
                        outputs = _outputs(flag, proven=proven if event == "push" else "")
                        runs = _evaluate(jobs[job]["if"], event, outputs, result=result)
                        required = _evaluate(env[f"{lane}_REQUIRED"], event, outputs, result=result)
                        assert runs == required, (lane, event, flag, proven, result)


def _queue_proof(tmp_path, listed: str, *, sha: str = "a" * 40, gh_status: int = 0) -> str:
    import os
    import subprocess

    step = next(step for step in _ci()["jobs"]["changes"]["steps"] if step.get("id") == "queue")
    assert step["if"] == "github.event_name == 'push'"
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    bins = tmp_path / "bin"
    bins.mkdir(exist_ok=True)
    gh = bins / "gh"
    gh.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" > "{tmp_path}/gh-args"\nprintf "%s" "$GH_LISTED"\nexit {gh_status}\n')
    gh.chmod(0o755)
    output = tmp_path / "outputs"
    output.write_text("")
    env = {
        **os.environ,
        "PATH": f"{bins}:{os.environ['PATH']}",
        "GH_LISTED": listed,
        "GITHUB_SHA": sha,
        "GITHUB_REPOSITORY": "example/repository",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    subprocess.run(["bash", "-c", step["run"]], env=env, check=True, capture_output=True, text=True)
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return values["queue_proven"]


def test_queue_proof_requires_a_successful_merge_group_run_of_this_exact_commit(tmp_path) -> None:
    sha = "a" * 40
    assert _queue_proof(tmp_path, f"{sha}\n", sha=sha) == "true"
    args = (tmp_path / "gh-args").read_text()
    assert "actions/workflows/ci.yml/runs?event=merge_group&head_sha=" + sha in args
    assert '.event == "merge_group"' in args and '.conclusion == "success"' in args
    assert '.path == ".github/workflows/ci.yml"' in args
    # Another commit, nothing listed, a failed lookup or an empty SHA keep the full push lanes.
    assert _queue_proof(tmp_path, "b" * 40 + "\n", sha=sha) == "false"
    assert _queue_proof(tmp_path, "", sha=sha) == "false"
    assert _queue_proof(tmp_path, f"{sha}\n", sha=sha, gh_status=1) == "false"
    assert _queue_proof(tmp_path, "\n", sha="") == "false"
    assert _queue_proof(tmp_path, "not-a-sha\n", sha="not-a-sha") == "false"


def test_queue_proof_is_published_by_the_classifier() -> None:
    changes = _ci()["jobs"]["changes"]
    assert changes["outputs"]["queue_proven"] == "${{ steps.queue.outputs.queue_proven }}"
    assert changes["permissions"]["actions"] == "read"
    # Last, so a failed classification never leaves a "proven" output behind.
    assert changes["steps"][-1]["id"] == "queue"


def test_full_matrix_is_one_reusable_workflow_with_ci_parity() -> None:
    workflow = _full()
    triggers = workflow.get(True, workflow.get("on"))
    assert set(triggers) == {"workflow_call"}
    assert workflow["permissions"] == {"contents": "read"}
    ci_env = _ci()["env"]
    for key in ("FORCE_JAVASCRIPT_ACTIONS_TO_NODE24", "AGENT_BOM_DEFER_PRODUCT_PROOF"):
        assert workflow["env"][key] == ci_env[key], key
    job = workflow["jobs"]["test-main"]
    assert job["name"] == "Full correctness (Python ${{ matrix.python-version }}, shard ${{ matrix.shard }})"
    assert "if" not in job
    assert job["strategy"]["fail-fast"] is False


def _release_needs(jobs: dict, name: str) -> set[str]:
    seen: set[str] = set()
    pending = [name]
    while pending:
        needs = jobs[pending.pop()].get("needs", [])
        for parent in [needs] if isinstance(needs, str) else needs:
            if parent not in seen:
                seen.add(parent)
                pending.append(parent)
    return seen


def test_release_runs_the_full_matrix_on_the_tagged_commit_before_publishing() -> None:
    """The matrix left main pushes; a tag still cannot publish without it passing on that exact SHA."""
    jobs = yaml.safe_load(RELEASE_WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    matrix = jobs["full-correctness"]
    assert matrix["uses"] == "./.github/workflows/full-correctness.yml"
    assert matrix["needs"] == "version-guard"
    assert matrix["permissions"] == {"contents": "read"}
    assert "if" not in matrix
    publishing = [
        name
        for name, job in jobs.items()
        if any(value == "write" and scope != "security-events" for scope, value in (job.get("permissions") or {}).items())
    ]
    assert {"pypi-publish", "docker-publish", "helm-publish", "github-release", "sign", "provenance"} <= set(publishing)
    for name in publishing:
        assert "full-correctness" in _release_needs(jobs, name), name


def test_nightly_and_manual_runs_call_the_full_matrix() -> None:
    jobs = _ci()["jobs"]
    for event in ("schedule", "workflow_dispatch"):
        assert _evaluate(jobs["test-main"]["if"], event, _outputs("", proven=""), result="skipped"), event
    for event in ("pull_request", "merge_group", "push"):
        for proven in ("true", "false", ""):
            assert not _evaluate(jobs["test-main"]["if"], event, _outputs("true", proven=proven)), (event, proven)
    assert jobs["test-main"]["permissions"] == {"contents": "read"}
