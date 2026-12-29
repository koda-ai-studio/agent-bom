"""Queue scheduling preserves complete proof while distributing expensive suites."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_unit_tests_run_in_parallel_with_ui_validation_and_are_required():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    unit = jobs["ui-unit"]
    assert unit["needs"] == "changes"
    # Keep the required validation context on prose PRs. Only the two
    # unit workers may skip, and only on a positive classification.
    guard = "(github.event_name != 'pull_request' || needs.changes.result != 'success' || needs.changes.outputs.prose_only != 'true')"
    assert "prose_only" not in jobs["ui"]["if"]
    assert unit["if"] == jobs["ui"]["if"].replace("!cancelled()", f"!cancelled() && {guard}", 1)
    assert unit["strategy"]["matrix"]["shard"] == [1, 2]
    assert "--shard=${{ matrix.shard }}/2" in "\n".join(s.get("run", "") for s in unit["steps"])
    assert "ui-unit" in jobs["test"]["needs"]
    gate = jobs["test"]["steps"][0]
    assert gate["env"]["UI_UNIT_RESULT"] == "${{ needs.ui-unit.result }}"
    assert "UI_UNIT" in gate["run"]


def test_postgres_durations_are_real_nonempty_module_measurements():
    data = json.loads((ROOT / "tests/.ci-postgres-durations.json").read_text())["files"]
    assert len(data) >= 100
    assert sum(data.values()) > 100
    assert all((ROOT / path).is_file() and seconds >= 0 for path, seconds in data.items())


def test_short_deployment_and_docs_checks_share_lint_runner():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    assert not {"compose-contract", "helm-profiles", "docs-strict"} & jobs.keys()
    steps = {s.get("name"): s for s in jobs["lint"]["steps"]}
    for name in [
        "Validate every shipped compose file and overlay combination",
        "Render shipped Helm profiles",
        "Build site (strict, no deploy)",
    ]:
        assert name in steps
        assert "if" in steps[name]
        assert not steps[name].get("continue-on-error")


def test_measured_expensive_graph_modules_do_not_pile_up_on_one_shard():
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    # Worker-seconds from merge_group run 44926518668, shard 5. This is a
    # historical replay of the imbalance, not a claim about future wall time.
    observed = {
        "tests/test_mcp_graph_agent_parity.py": 540.57,
        "tests/test_estate_v2_scale.py": 111.54,
        "tests/test_demo_graph_finding_node_parity.py": 68.56,
        "tests/test_current_estate_alias_reads.py": 53.60,
        "tests/api/test_api_proxy_scorecard.py": 22.19,
        "tests/test_graph_relationship_contract.py": 19.83,
        "tests/test_inventory_query_work.py": 10.23,
        "tests/test_ocsf_boundary.py": 9.51,
        "tests/api/test_current_graph_estate.py": 9.06,
        "tests/test_graph_qualification.py": 8.77,
        "tests/api/test_scan_detail_perf_budget.py": 8.40,
        "tests/test_image_identity_and_partial_scan.py": 7.14,
    }
    files = discover_test_files(ROOT / "tests")
    shards = plan_shards(files, total=18, durations=load_durations(DURATIONS_FILE))
    assigned = [path for shard in shards for path in shard]
    assert len(assigned) == len(set(assigned)) == len(files)
    assert set(assigned) == set(files)
    loads = [sum(observed.get(path.relative_to(ROOT).as_posix(), 0) for path in shard) for shard in shards]
    # Leave at least 219 worker-seconds of the old 869-second cluster on
    # other runners, while retaining every test module exactly once.
    assert max(loads) <= 650, loads


def test_correctness_plan_reserves_serial_budget_cost_only_for_the_full_lane(tmp_path):
    from scripts.pytest_ci_plan import plan_shards

    # 160 identical modules at 20 worker-seconds on 4-core runners.
    files = [tmp_path / f"test_light_{i}.py" for i in range(160)]
    for path in files:
        path.touch()
    weights = dict.fromkeys(files, 20.0)
    full = plan_shards(files, total=18, durations=weights)
    assert all(full)
    assert sorted(p for batch in full for p in batch) == sorted(files)
    assert len(full[0]) < min(map(len, full[1:]))
    # The live database contract has no serial graph budget.
    pg = plan_shards(files, total=5, durations=weights)
    assert [len(batch) for batch in pg] == [32] * 5


def test_ci_scheduler_keeps_seeded_reads_local_without_serializing_mutations():
    from scripts.ci_pytest_workers import MEMORY_HEAVY_MODULES, distribution

    for module in ("tests/test_mcp_graph_agent_parity.py", "tests/test_graph_demo_identity_contracts.py"):
        assert distribution(["tests/test_unit.py", module]) == "loadfile"
        assert distribution([module, *MEMORY_HEAVY_MODULES]) == "worksteal"
    assert distribution(["tests/test_unit.py"]) == "worksteal"

    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    run = next(s["run"] for s in jobs["test-shard"]["steps"] if s.get("name") == "Run full correctness shard")
    assert 'DIST=$(uv run python scripts/ci_pytest_workers.py --distribution "${TESTS[@]}")' in run
    assert 'AGENT_BOM_PYTEST_SELECTION="$SELECTION" uv run pytest tests' in run
    assert '-n "$WORKERS" --dist "$DIST"' in run


def test_read_only_coverage_stays_with_its_module_seed():
    from scripts.ci_pytest_workers import MEMORY_HEAVY_MODULES, distribution

    for module in (
        "test_demo_estate_read_parity.py",
        "test_demo_estate_bootstrap_reads.py",
        "test_demo_graph_finding_node_parity.py",
        "test_graph_page_edges_are_not_double_counted.py",
        "test_demo_estate_framework_count_parity.py",
        "test_demo_estate_finding_parity.py",
        "test_seeded_read_contracts.py",
    ):
        assert distribution([f"tests/{module}"]) == "loadfile"
        assert distribution([f"tests/{module}", *MEMORY_HEAVY_MODULES]) == "worksteal"
        assert "shared_demo_estate_client" in (ROOT / "tests" / module).read_text()


def test_per_case_rebuilds_do_not_serialize_behind_module_fixture_scheduling():
    from scripts.ci_pytest_workers import distribution
    from scripts.ci_shard_balance import balance_shards

    shared = Path("tests/test_graph_demo_identity_contracts.py")
    rebuild = Path("tests/test_demo_estate_bootstrap_rebuild.py")
    showcase = Path("tests/test_showcase_graph_seeding.py")
    # An arbitrary affected-test selection can contain both fixture lifetimes.
    for suite in (showcase, rebuild):
        assert distribution([str(shared), str(suite)]) == "worksteal"
    weights = {rebuild: 208.0, showcase: 221.0, shared: 94.0, Path("tests/test_large.py"): 300.0}
    shards = balance_shards(weights, total=3, capacity_aware=True)
    assert sorted(p for shard in shards for p in shard) == sorted(weights)
    assert next(shard for shard in shards if shared in shard) == sorted([shared, Path("tests/test_large.py")])


def test_isolated_graph_timings_have_headroom_on_large_plans(tmp_path):
    from scripts.pytest_ci_plan import plan_shards

    files = [tmp_path / f"test_{index}.py" for index in range(640)]
    for path in files:
        path.touch()
    weights = dict.fromkeys(files, 16.0)
    shards = plan_shards(files, total=18, durations=weights)
    # The serial budgets alone took 51 seconds in multiple hosted runs.
    assert (min(map(len, shards[1:])) - len(shards[0])) * 16 / 4 >= 51
    assert sorted(p for shard in shards for p in shard) == sorted(files)


def test_export_cache_and_independent_estate_builds_do_not_share_a_single_runner():
    from scripts.ci_pytest_workers import distribution
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    # Run 51984312130, shard 14. These five suites alone took 519 worker-seconds.
    heavy = {
        "tests/test_demo_estate_suppression_parity.py": 167,
        "tests/test_serving_evidence_views.py": 111,
        "tests/test_demo_estate_one_count_source.py": 101,
        "tests/test_graph_export_canonical_parity.py": 85,
        "tests/test_demo_store_isolation.py": 55,
    }
    files = discover_test_files(ROOT / "tests")
    shards = plan_shards(files, total=18, durations=load_durations(DURATIONS_FILE))
    loads = [sum(heavy.get(p.relative_to(ROOT).as_posix(), 0) for p in shard) for shard in shards]
    assert sum(loads) == sum(heavy.values())
    assert max(loads) <= sum(heavy.values()) / 2, loads
    # The showcase cache is process-local. Keep its readers on one worker.
    export = "tests/test_graph_export_canonical_parity.py"
    assert distribution([export]) == "loadfile"
    assert distribution([export, "tests/test_demo_estate_suppression_parity.py"]) == "worksteal"


def test_slow_rebuild_shard_does_not_repeat_the_recorded_cluster():
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    # Replay worker-seconds from shard 7 of run 52186531395. The planner
    # uses a separate run, so this checks distribution on unseen timings.
    observed = {
        "tests/test_demo_estate_bootstrap_rebuild.py": 166.11,
        "tests/test_push_ingest_digest_processes.py": 99.53,
        "tests/test_serving_change_detection.py": 77.45,
        "tests/test_postgres_ci_suite_coverage.py": 58.60,
        "tests/graph/test_snapshot_paths.py": 24.70,
        "tests/api/test_inventory_revision_cache.py": 25.82,
        "tests/test_skill_audit_accuracy_gate.py": 18.46,
    }
    files = discover_test_files(ROOT / "tests")
    shards = plan_shards(files, total=18, durations=load_durations(DURATIONS_FILE))
    loads = [sum(observed.get(path.relative_to(ROOT).as_posix(), 0) for path in shard) for shard in shards]
    # Distribute at least a third of the former cluster to other runners.
    assert max(loads) <= sum(observed.values()) * 2 / 3, loads


def test_queue_rebuilds_do_not_concentrate_on_one_runner():
    from scripts.pytest_ci_plan import DURATIONS_FILE, discover_test_files, load_durations, plan_shards

    # Four independent database setups on shard 6 in queue run 52593543501.
    # Keep the mutation and configuration boundaries, spread their cost.
    expensive = {
        "tests/test_demo_estate_suppression_parity.py",
        "tests/test_demo_estate_cis_single_source.py",
        "tests/api/test_posture_counts_precompute.py",
        "tests/test_demo_estate_vuln_db_isolation.py",
    }
    files = discover_test_files(ROOT / "tests")
    shards = plan_shards(files, total=18, durations=load_durations(DURATIONS_FILE))
    assert sorted(path for shard in shards for path in shard) == sorted(files)
    groups = [expensive.intersection(path.relative_to(ROOT).as_posix() for path in shard) for shard in shards]
    assert set().union(*groups) == expensive
    assert max(map(len, groups)) <= 2, groups
