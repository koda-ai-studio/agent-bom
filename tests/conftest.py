"""Global test fixtures for shared module state reset."""

from __future__ import annotations

import atexit
import importlib
import inspect
import logging
import os
import shutil
import sqlite3
import sys
import tempfile
import types
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

# Seeded demo-estate clients: per-test ``demo_estate_client`` and per-module
# ``shared_demo_estate_client`` for read-only suites.
pytest_plugins = [
    "tests._ci_selection",
    "tests._demo_estate_fixtures",
    "tests._registry_isolation",
    "tests._tenant_env_isolation",
    "tests._vuln_db_isolation",
]

os.environ.setdefault("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", "1")
os.environ.setdefault("AGENT_BOM_NO_AUTH_ROLE", "admin")

# Graph fixtures carry fixed calendar dates. Under the 180-day default retention a
# snapshot dated 2026-06-01 drops out of history reads on 2026-11-28, so suites
# start failing as the calendar advances. Keep fixture history readable for the
# session; retention tests remove this and exercise the real default.
os.environ.setdefault("AGENT_BOM_GRAPH_RETENTION_DAYS", "36500")

# Force a wide, deterministic console width. Under pytest-xdist there is no TTY,
# so Rich defaults to 80 cols and wraps long output (e.g. file paths) across
# lines — breaking substring assertions on CLI output. Pin it so tests render
# identically whether run serially or in parallel workers.
os.environ.setdefault("COLUMNS", "200")

# Isolate persistent runtime state (e.g. the protection-engine kill-switch
# file, default ~/.agent-bom/killswitch.json) into a throwaway per-process
# directory. Without this, a test that trips the kill-switch persists a blocked
# CRITICAL state to the real home dir, and a later ProtectionEngine.start() on
# the same xdist worker restores it — leaking "critical" into unrelated shield
# tests. Each worker process gets its own dir, so workers never collide.
#
# The suite must never read or write the real home either: several stores
# default to ``Path.home()`` paths, and module-level path constants are computed
# at import time. Point HOME at a throwaway per-process dir BEFORE any agent_bom
# import, and force (not setdefault) the state dir so a developer's exported
# AGENT_BOM_STATE_DIR / store paths can never be the suite's write target.
_TEST_HOME = str(Path(tempfile.mkdtemp(prefix="agent-bom-test-home-")).resolve())
_TEST_STATE_DIR = str(Path(tempfile.mkdtemp(prefix="agent-bom-test-state-")).resolve())


def _remove_test_dirs() -> None:
    # Each worker's state dir reaches ~2 GB; leaving them behind fills the disk.
    for path in (_TEST_HOME, _TEST_STATE_DIR):
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_remove_test_dirs)
os.environ["HOME"] = _TEST_HOME
os.environ["AGENT_BOM_STATE_DIR"] = _TEST_STATE_DIR
# The suite's state dir doubles as the pinned demo data dir, so demo-estate
# tests run "isolated" without ever resolving a product directory.
os.environ["AGENT_BOM_DEMO_STATE_DIR"] = _TEST_STATE_DIR
_REAL_STORE_PATH_ENVS = (
    "AGENT_BOM_DB",
    "AGENT_BOM_GRAPH_DB",
    "AGENT_BOM_LOCAL_ANALYTICS_DB",
    "AGENT_BOM_SCAN_CACHE",
    "AGENT_BOM_DELIVERY_DB",
    "AGENT_BOM_POSTURE_WEBHOOK_OUTBOX_DB",
    "AGENT_BOM_ADOPTION_EVENTS_DB",
    "AGENT_BOM_SIDE_SCAN_STATE_DB",
    "AGENT_BOM_REPORT_ARTIFACT_DIR",
    "AGENT_BOM_MITRE_CATALOG_PATH",
    "AGENT_BOM_ATLAS_CATALOG_PATH",
    "AGENT_BOM_DEMO_ESTATE",
)
for _var in _REAL_STORE_PATH_ENVS:
    os.environ.pop(_var, None)
# Commits made by tests need an identity; the throwaway HOME has no config.
for _var, _value in (
    ("GIT_AUTHOR_NAME", "agent-bom tests"),
    ("GIT_AUTHOR_EMAIL", "tests@example.invalid"),
    ("GIT_COMMITTER_NAME", "agent-bom tests"),
    ("GIT_COMMITTER_EMAIL", "tests@example.invalid"),
):
    os.environ.setdefault(_var, _value)


_ISOLATED_ENV = {
    "HOME": _TEST_HOME,
    "AGENT_BOM_STATE_DIR": _TEST_STATE_DIR,
    "AGENT_BOM_DEMO_STATE_DIR": _TEST_STATE_DIR,
}


_TEMP_ROOTS = tuple({Path(tempfile.gettempdir()).resolve(), Path("/tmp").resolve()})


def _is_temporary_path(value: str | None) -> bool:
    if not value:
        return False
    resolved = Path(value).expanduser().resolve()
    return any(resolved.is_relative_to(root) for root in _TEMP_ROOTS)


def _pin_isolated_env() -> None:
    # A broader-scoped fixture may already point these at its own temp dir;
    # keep that. Anything missing or non-temporary is re-pinned.
    for name, value in _ISOLATED_ENV.items():
        if not _is_temporary_path(os.environ.get(name)):
            os.environ[name] = value


@pytest.fixture(autouse=True)
def _reset_current_graph_prewarm():
    """An app started by an earlier test can leave the warm-up `running`, holding readiness for 120 s."""
    prewarm = sys.modules.get("agent_bom.api.current_graph_prewarm")
    if prewarm is not None:
        prewarm.reset_current_graph_prewarm()
    yield


@pytest.fixture(autouse=True)
def _clear_egress_resolution_cache():
    """A resolver stub in one test must not answer for the same host in the next."""
    resolution = sys.modules.get("agent_bom.core.egress_resolution")
    if resolution is not None:
        resolution.clear_resolution_cache()
    yield


@pytest.fixture(autouse=True)
def _drain_auth_failure_receipts():
    """Receipts are written after the response; none may land in the next test's audit store."""
    yield
    receipts = sys.modules.get("agent_bom.api.auth_failure_receipts")
    if receipts is not None:
        receipts.RECEIPTS.flush(timeout=5)


@pytest.fixture(autouse=True)
def _isolate_home_and_state_dir():
    """Guarantee HOME and the data dirs are temporary around every test.

    A test that deletes them or points them at a non-temporary path is reset
    before the next test, so no test can resolve the real home through a
    leaked environment. Restores by hand rather than via ``monkeypatch`` for
    the teardown-ordering reason given in ``_no_vuln_db_download``.
    """
    _pin_isolated_env()
    try:
        yield
    finally:
        _pin_isolated_env()


_CONNECTIONS_KEY_ENVS = (
    "AGENT_BOM_CONNECTIONS_KEY",
    "AGENT_BOM_CONNECTIONS_KEY_FILE",
    "AGENT_BOM_CONNECTIONS_KEY_PROVIDER",
    "AGENT_BOM_CONNECTIONS_KEY_REF",
)


@pytest.fixture(autouse=True)
def _restore_connections_key_env():
    """Put the at-rest key settings back after every test.

    Booting ``serve`` on loopback seeds a local key and writes
    ``AGENT_BOM_CONNECTIONS_KEY_FILE`` straight into ``os.environ``; without
    this, every later test on the worker would seal secrets with it.
    """
    before = {name: os.environ.get(name) for name in _CONNECTIONS_KEY_ENVS}
    yield
    for name, value in before.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    # A test's monkeypatch can restore the environment before this teardown
    # while leaving resolved key material cached. Always reset that cache.
    crypto = sys.modules.get("agent_bom.api.connection_crypto")
    if crypto is not None:
        crypto.reset_key_cache()


# The control-plane lifecycle stores (agent identity, JIT grants, runtime
# session/event) are durable-by-default in production: without config they now
# persist to a SQLite file under AGENT_BOM_STATE_DIR instead of memory. In the
# test suite that shared on-disk file would leak rows between tests that rely on
# the implicit default on the same xdist worker. Opt into the explicit ephemeral
# (in-memory) tier for the suite so those tests stay isolated; the durable
# default and the SQLite/Postgres tiers are exercised directly by the stores'
# own tests, which construct the backends explicitly. Production never sets this.
os.environ.setdefault("AGENT_BOM_EPHEMERAL_STORE", "1")
os.environ.setdefault("AGENT_BOM_DEMO_STORY_PREWARM", "0")
# Write-time posture precompute runs on a background thread; tests that count
# read-time computations opt in explicitly.
os.environ.setdefault("AGENT_BOM_POSTURE_PRECOMPUTE", "0")
# The post-seed/post-push exec-read warm-up is a background thread too; its own tests opt in.
os.environ.setdefault("AGENT_BOM_EXEC_PREWARM", "0")
# The start-up current-graph prewarm reads jobs on a background thread after the lifespan
# starts; tests that count store reads would see it. Its own tests opt in.
os.environ.setdefault("AGENT_BOM_CURRENT_GRAPH_PREWARM", "0")
# Admitted pushes and current-estate rebuilds ingest in spawned child interpreters when the
# stores are a shared SQLite file. Each child imports the whole API, and a pool lives until its
# test worker exits, so the suite keeps them in process; tests/api/test_push_ingest_process.py
# (and any test that clears this) exercises the child path.
os.environ.setdefault("AGENT_BOM_PUSH_INGEST_ISOLATION", "thread")
# A plain scan joins the CISA KEV catalog; keep the suite hermetic by reading
# only local caches (the isolated state dir has none, so KEV reads "unknown").
os.environ.setdefault("AGENT_BOM_KEV_DEFAULT_JOIN", "cache")
# The same for the EPSS join a plain scan runs.
os.environ.setdefault("AGENT_BOM_EPSS_DEFAULT_JOIN", "cache")
# Fixture scan reports carry fixed historical timestamps; the 90-day whole-run
# age cap on the local analytics mirror would silently drop them on write.
# Tests of the cap itself set the variable explicitly.
os.environ.setdefault("AGENT_BOM_ANALYTICS_MAX_RUN_AGE_DAYS", "0")
# Every graph producer must satisfy the relationship contract under test;
# production defaults to warn and records counts in analysis_status. A module
# opts out with ``pytest.mark.graph_contract("warn")`` (see pytest_runtest_setup).
os.environ.setdefault("AGENT_BOM_GRAPH_CONTRACT", "strict")


# Captured when this conftest is imported, before any fixture of any scope runs.
_AGENT_BOM_LOGGING_BASELINE = (
    logging.getLogger("agent_bom").level,
    tuple(logging.getLogger("agent_bom").handlers),
    logging.getLogger("agent_bom").propagate,
    logging.getLogger().level,
)


def _apply_agent_bom_logging_baseline() -> None:
    level, handlers, propagate, root_level = _AGENT_BOM_LOGGING_BASELINE
    logger = logging.getLogger("agent_bom")
    logger.setLevel(level)
    logger.handlers = list(handlers)
    logger.propagate = propagate
    logging.getLogger().setLevel(root_level)


@pytest.fixture(autouse=True)
def _restore_agent_bom_logging():
    """Run every test against the session's original ``agent_bom`` logging.

    ``setup_logging`` mutates the process-global ``agent_bom`` logger: it sets
    the level and replaces the handler list. ``agent-bom scan --quiet`` calls
    ``setup_logging(level="ERROR")``, so any CLI scan raises the level for
    every later test in the same process, and ``caplog`` then sees no
    ``agent_bom.*`` warnings (the record is dropped at the logger's own level).

    The baseline is the state at conftest import, not a snapshot taken when
    each test starts: module- and session-scoped fixtures run before this
    function-scoped fixture, so a module fixture that runs a quiet CLI scan
    (``tests/graph/test_occurrence_applicability.py``,
    ``tests/test_output_render_characterization.py``) would otherwise become
    the "saved" state and be re-applied after every later test on the worker.
    Reproduced with ``pytest -p no:randomly -n 0
    tests/graph/test_occurrence_applicability.py
    tests/test_gcp_inventory_characterization.py``.
    """
    _apply_agent_bom_logging_baseline()
    try:
        yield
    finally:
        _apply_agent_bom_logging_baseline()


@pytest.fixture(autouse=True)
def _no_vuln_db_download(request):
    """Keep the suite off the network when a CLI scan decides to refresh.

    The suite runs under ``-m "not network"``, but that marker only deselects
    tests that declare it — it cannot stop a scan from auto-refreshing the vuln
    DB, which downloads the advisory corpus. With no cache (every CI runner)
    that cost made three CLI tests the whole job's critical path at 750-990s
    each.

    Patched at the module attribute rather than via ``AGENT_BOM_VULN_DB_OFFLINE``
    on purpose: that env var also disables network *enrichment*, so setting it
    suite-wide silently changes what the NVD/CWE/EPSS paths do. This stops the
    download and nothing else. ``scan_cmd`` imports ``sync_db`` inside the
    function, so it resolves this patch; tests that import it directly keep the
    real one, and tests that patch it themselves still override this. Tests of
    ``sync_db`` itself opt out with ``@pytest.mark.real_vuln_db_sync``.

    Restores by hand rather than via ``monkeypatch``: requesting that fixture
    here would construct it before every module-local fixture, moving its
    env-restoring teardown after theirs. A module that reloads config on
    teardown would then reload it against environment the test had not yet
    finished unwinding.
    """
    if "real_vuln_db_sync" in request.keywords:
        yield
        return

    import agent_bom.db.sync as db_sync

    original = db_sync.sync_db
    db_sync.sync_db = lambda *a, **k: 0
    try:
        yield
    finally:
        db_sync.sync_db = original


@pytest.fixture(autouse=True)
def _no_pypi_resolution():
    """Keep unlocked-Python resolution off the network.

    An online scan of a project with no lockfile and no virtualenv resolves its
    declared ranges against PyPI. In the suite every such lookup fails as if the
    registry were unreachable (a named coverage gap); tests that exercise the
    resolver patch ``fetch_pypi_json`` with an in-memory index. Restored by hand
    for the same fixture-ordering reason as ``_no_vuln_db_download``.
    """
    from agent_bom.parsers import pypi_resolution

    def _unreachable(url: str):
        raise pypi_resolution.PyPIUnavailableError("network disabled in the test suite")

    original = pypi_resolution.fetch_pypi_json
    pypi_resolution.fetch_pypi_json = _unreachable
    try:
        yield
    finally:
        pypi_resolution.fetch_pypi_json = original


@pytest.fixture(autouse=True)
def _no_live_registry_pulls():
    """Keep daemonless image pulls off the network.

    ``scan_image`` tries the image's registry before the Docker daemon. In the
    suite every registry request fails as if the registry were unreachable, so
    daemon-path tests keep exercising the daemon; registry tests swap in the
    in-memory registry from ``tests/_oci_registry_fake.py``.
    """
    import httpx

    from agent_bom.oci_registry import client as registry_client

    def _unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network disabled in the test suite", request=request)

    original = registry_client._default_transport
    registry_client._default_transport = lambda: httpx.MockTransport(_unreachable)
    try:
        yield
    finally:
        registry_client._default_transport = original


def _reset_runtime_state() -> None:
    # Keep both throttling and the caller's latest result local to each test.
    mcp_server = sys.modules.get("agent_bom.mcp_server")
    if mcp_server is not None:
        mcp_server._caller_rate_windows.clear()

    # Only the worker's private database, never an environment-supplied path.
    # A separate MCP server or reloaded module can write through a different
    # store. Preserve the schema for every instance that has cached readiness.
    path = Path(_TEST_STATE_DIR) / "mcp-scan-results.db"
    if path.is_file() and not path.is_symlink():
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("DELETE FROM mcp_scan_results")
    try:
        state_dir = Path(os.environ["AGENT_BOM_STATE_DIR"])
        (state_dir / "killswitch.json").unlink(missing_ok=True)
        (state_dir / "killswitch.tmp").unlink(missing_ok=True)
    except Exception:
        pass  # best-effort cleanup of per-test runtime state files


def _reset_enrichment_posture_state() -> None:
    # The enrichment circuit-breaker state (agent_bom.enrichment_posture._states)
    # is process-global. A test that records >= threshold consecutive OSV
    # failures opens the OSV circuit for minutes; once open,
    # query_osv_batch_impl skips ALL remote queries, so a later test on the same
    # xdist worker builds zero OSV queries and sees empty ecosystem/vuln results
    # (e.g. "Maven not in queried ecosystems: set()"). Clear it between tests so
    # circuit state from one test cannot leak into the next.
    try:
        from agent_bom.enrichment_posture import reset_enrichment_posture_for_tests

        reset_enrichment_posture_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment
    # A scan that reaches the live CISA KEV / EPSS / NVD feeds caches them in
    # memory and under the per-process state dir for 24h; every later offline
    # scan on the worker would join that catalog instead of its own fixtures.
    try:
        from tests.enrichment_cache_reset import reset_enrichment_caches

        reset_enrichment_caches()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_scan_warning_state() -> None:
    # Coverage / scan warnings live on threading.local. Under xdist that is
    # per-worker-thread state across many tests: a prior scan can leave an
    # offline_ecosystem_gap dict (no "reason") that makes a later assertion on
    # consume_coverage_warnings()[0]["reason"] raise KeyError. Drain both
    # channels between tests.
    # Scan-performance counters (e.g. unfixed OS findings suppressed) feed the
    # zero-findings verdict, so a prior scan's count must not leak either.
    try:
        from agent_bom.scanners.state import reset_scan_performance, reset_scan_warnings

        reset_scan_warnings()
        reset_scan_performance()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_resolver_state() -> None:
    try:
        import agent_bom.resolver as resolver

        resolver._NPM_LATEST_CACHE.clear()
        if hasattr(resolver, "_NPM_LATEST_INFLIGHT"):
            resolver._NPM_LATEST_INFLIGHT.clear()
        resolver._PYPI_INFO_CACHE.clear()
        if hasattr(resolver, "_PYPI_INFO_INFLIGHT"):
            resolver._PYPI_INFO_INFLIGHT.clear()
        resolver._NPM_RATE_LIMIT_UNTIL = 0.0
        resolver._NPM_RATE_LIMIT_HITS = 0
        resolver.reset_performance_stats()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_registry_state() -> None:
    try:
        from agent_bom.mcp_server_helpers import reset_registry_cache_for_tests

        reset_registry_cache_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    try:
        from agent_bom import parsers as parsers

        parsers._registry_cache = None
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Cloud provider entry-point registry is process-global. A test that
    # registers a fake entry-point provider (and toggles entrypoints_enabled)
    # would otherwise leak warnings + provider rows into the next test on the
    # same xdist worker, breaking the discovery-provider contract assertions.
    try:
        import agent_bom.cloud as cloud_registry

        cloud_registry._reset_provider_registry_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_identity_cache_state() -> None:
    # JWKS responses are cached in a process-global dict keyed by URI with a
    # 1-hour TTL. test_fetch_jwks_cached pre-populates it; without a reset a
    # later test fetching the same URI gets the stale cached doc instead of its
    # own mocked httpx response. Clear it so JWKS tests are order-independent.
    try:
        import agent_bom.agent_identity as agent_identity

        with agent_identity._jwks_lock:
            agent_identity._jwks_cache.clear()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _sync_test_auth_config_from_env() -> None:
    """Re-read auth posture flags from env after per-test env mutations."""
    try:
        import agent_bom.config as config

        config.DEMO_ESTATE = (os.environ.get("AGENT_BOM_DEMO_ESTATE") or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        role = (os.environ.get("AGENT_BOM_NO_AUTH_ROLE") or "admin").strip()
        config.NO_AUTH_ROLE = role
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_api_runtime_state() -> None:
    try:
        from agent_bom.api.stores import set_scim_store

        set_scim_store(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    try:
        from agent_bom.api.finding_reachability import clear_reachability_index_cache

        clear_reachability_index_cache()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Read-path count caches are process-global and TTL'd, so a count captured
    # against one test's store would otherwise be served to the next test on the
    # same worker — which swaps the store but not the cache.
    try:
        from agent_bom.api import job_status_count_cache
        from agent_bom.api.findings_count_cache import reset_findings_count_cache

        job_status_count_cache.reset()
        reset_findings_count_cache()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Adaptive backpressure controllers are process-global: slow reads in one
    # test can open a path's cooldown and turn the next test's first request
    # into a 429 on the same worker.
    try:
        from agent_bom.backpressure import reset_backpressure_for_tests

        reset_backpressure_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    try:
        from agent_bom.api.routes.graph_routes import path_count

        path_count.clear()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    try:
        from agent_bom.api.read_cache import clear_read_cache

        clear_read_cache()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Sidebar responses include agent IDs derived from the current test's
    # discovery inputs. Keeping them across tests makes detail reads resolve
    # another app's IDs against newly reset stores and return spurious 404s.
    try:
        from agent_bom.api.routes.discovery import _clear_agents_response_cache_for_tests

        _clear_agents_response_cache_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Request activity from one test must not defer the next test's background work.
    try:
        from agent_bom.api import foreground_activity

        foreground_activity.reset()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # The API key store and the "env keys already seeded" flag are
    # process-global. A test that seeds API keys (or configures auth) would
    # otherwise leave them set, so a later test on the same xdist worker that
    # expects unauthenticated access gets a 401. Reset to a fresh in-memory
    # store and re-arm the env seeding so each test starts from a clean slate.
    try:
        from agent_bom.api import server as api_server
        from agent_bom.api.auth import KeyStore, set_key_store

        set_key_store(KeyStore())
        api_server._env_api_keys_seeded = False
        api_server._runtime_api_key_seeded = False
        api_server._api_key = None
        api_server.set_dev_api_key(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    _sync_test_auth_config_from_env()

    # Rebuild the live middleware only after the key store, runtime key flags,
    # and config constants have been reset.  APIKeyMiddleware is retained in
    # pure no-auth mode so this ordering is now security-significant: building
    # it against the previous test's key store or auth env makes the next test
    # inherit a stale fail-open/fail-closed posture.
    try:
        from agent_bom.api import server as api_server

        api_server.configure_api(api_key=None)
        _mark_api_auth_runtime_synced()
    except Exception:
        _mark_api_auth_runtime_unsynced()

    # FastAPI dependency overrides are stored on the app object and persist
    # across tests; a leaked override changes auth/behaviour for unrelated
    # tests sharing the worker.
    try:
        from agent_bom.api.server import app

        app.dependency_overrides.clear()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # The in-memory scan-job hot cache (_jobs) is process-global. list_jobs()
    # consults it directly even when the store is mocked, so a job left behind
    # by an earlier test (e.g. one that called store.put) leaks into a later
    # test on the same xdist worker — changing whether list_jobs hydrates from
    # the store and corrupting tenant-isolation assertions. Clear it so each
    # test starts with an empty hot cache.
    try:
        from agent_bom.api import stores as api_stores

        with api_stores._jobs_lock:
            api_stores._jobs.clear()
            api_stores._job_locks.clear()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment

    # Local dispatch claims live until the submitted Future completes. Tests
    # commonly replace the submitter with a synchronous recorder, so no Future
    # callback exists to release those claims. Clear the process-local registry
    # with its production lock between tests; real workers release in the done
    # callback or on submission failure.
    try:
        from agent_bom.api import scan_queue

        scan_queue.reset_local_dispatches_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _drain_scan_executor() -> None:
    # The API scan pipeline runs jobs on a process-global ThreadPoolExecutor and
    # resolves the full transitive dependency tree of the discovered estate. A
    # test that submits a scan job (POST /v1/scan, submit_scan_job) and returns
    # without awaiting completion leaves that worker thread running into later
    # tests on the same xdist worker. Its allocations then inflate a peak-memory
    # (tracemalloc) assertion in an unrelated graph test, and its stderr progress
    # banners corrupt commands whose stdout is parsed as JSON — nondeterministic
    # order-flakes that a work-stealing distribution surfaces. Drain the executor
    # so no scan thread outlives the test that started it; get_executor() lazily
    # recreates a fresh pool on next use.
    try:
        from agent_bom.api import pipeline

        pipeline.shutdown_scan_executor(wait=True, cancel_futures=True)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


# Drains return as soon as the work is idle; the bound only stops a hung reader, and a loaded
# shared runner can take well over ten seconds to finish a warm-up queued by the test before.
_DRAIN_SECONDS = 60


@pytest.fixture(autouse=True, scope="session")
def _posture_precompute_starts_at_once():
    """In process the precompute waits for requests to pause; teardown drains it, so every test would wait that pause."""
    from agent_bom.api import posture_counts_cache

    posture_counts_cache.PRECOMPUTE_QUIET_SECONDS = 0.0
    yield


def _drain_graph_warmups() -> None:
    # A scan commit queues background readers that resolve the active stores.
    # Finish them before restoring those stores: otherwise an earlier test's
    # warm-up can read the next test's graph and alter its cache/load counts.
    for name in (
        "agent_bom.api.graph_rollup_prewarm",
        "agent_bom.api.finding_reachability_prewarm",
        "agent_bom.api.exec_read_prewarm",
        "agent_bom.api.findings_first_page_prewarm",
    ):
        module = sys.modules.get(name)
        if module is not None:
            assert module.wait_idle(_DRAIN_SECONDS), f"Background graph warm-up did not finish: {name}"
    posture = sys.modules.get("agent_bom.api.posture_counts_cache")
    if posture is not None:
        assert posture.wait_for_running_posture_precompute(_DRAIN_SECONDS), "Posture precompute did not finish"
    # Current-estate refresh has its own queue. Drain it before fixture cleanup
    # restores store pointers or another performance test starts measuring.
    module = sys.modules.get("agent_bom.api.current_graph_builds")
    if module is not None:
        assert module._QUEUE.wait_idle(_DRAIN_SECONDS), "Current graph projection build did not finish"


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_teardown(item: pytest.Item, nextitem: pytest.Item | None):
    """Finish readers before fixture finalizers restore their stores and patches."""
    del item, nextitem
    try:
        _drain_scan_executor()
        _drain_graph_warmups()
    finally:
        # Preserve fixture cleanup and still propagate a failed drain.
        yield


def _reset_proxy_route_state() -> None:
    # The proxy status/alerts route keeps process-global in-memory buffers:
    # a bounded _proxy_alerts deque, its _proxy_alerts_total counter, the latest
    # _proxy_metrics / _proxy_metrics_by_tenant snapshots, and a 24h audit-event
    # dedupe table (_audit_dedupe, guarded by _audit_dedupe_lock, up to 50k
    # entries). _load_proxy_alerts only falls back to the AGENT_BOM_LOG file when
    # _proxy_alerts is EMPTY, so an alert left in the deque by an earlier test
    # makes /v1/proxy/status ignore the log and report the wrong count (e.g.
    # test_proxy_status_from_log asserting total_alerts==1 gets 0). The dedupe
    # table is just as order-sensitive: a (tenant, event_id) key emitted by one
    # test suppresses the same event in a later test asserting emission, so a
    # test that ingests then one that re-ingests the same id can flake. Clear all
    # of them so each test starts clean. The dedupe table uses the route's own
    # lock-safe reset helper.
    try:
        from agent_bom.api.routes import proxy as proxy_routes

        proxy_routes._proxy_alerts.clear()
        proxy_routes._proxy_alerts_total = 0
        proxy_routes._proxy_metrics = None
        proxy_routes._proxy_metrics_by_tenant.clear()
        proxy_routes._reset_audit_dedupe_for_tests()
        proxy_routes._reset_ws_handshake_rate_limit_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _reset_durable_store_singletons() -> None:
    from agent_bom.api.blueprint_store import set_blueprint_store
    from agent_bom.api.export_destination_store import set_export_destination_store
    from agent_bom.api.export_schedule_store import set_export_schedule_store
    from agent_bom.api.kspm_posture_store import set_kspm_posture_store
    from agent_bom.api.report_job_store import reset_report_job_store
    from agent_bom.api.skills_scan_store import set_skills_scan_store
    from agent_bom.cloud.side_scan_lifecycle import reset_side_scan_state_store
    from agent_bom.ticketing.connection_store import set_ticketing_store

    # A successful test's tmp_path may already be deleted when the next test
    # selects a backend. Never retain those SQLite paths across test boundaries.
    set_blueprint_store(None)
    set_export_destination_store(None)
    set_export_schedule_store(None)
    set_kspm_posture_store(None)
    set_skills_scan_store(None)
    set_ticketing_store(None)
    reset_report_job_store()
    reset_side_scan_state_store()
    # The agent-identity, JIT-grant, and runtime session/event stores are now
    # durable by default (SQLite under AGENT_BOM_STATE_DIR — the isolated temp
    # dir set above — instead of in-memory). Their selectors memoize a
    # process-global singleton on first use, so a store created (and the rows
    # written) by one test would otherwise persist into the next test on the
    # same xdist worker via the singleton AND the on-disk file. Reset the
    # singletons to None so each test reselects a fresh store, and the per-test
    # AGENT_BOM_DB-free default reads/writes only the isolated state dir.
    try:
        from agent_bom.api.agent_identity_store import set_agent_identity_store

        set_agent_identity_store(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment
    try:
        from agent_bom.api.runtime_event_store import set_runtime_event_store

        set_runtime_event_store(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment
    try:
        from agent_bom.api.gateway_activity_store import set_gateway_activity_store

        set_gateway_activity_store(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment
    try:
        from agent_bom.api.cost_store import set_cost_store

        set_cost_store(None)
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment
    try:
        from agent_bom.api.shared_auth_state import reset_auth_state_for_tests

        reset_auth_state_for_tests()
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


# Auth-influencing env vars. ``configure_api`` re-derives whether the API key
# middleware is installed from these on every call (server.py auth_configured),
# so any one of them left set makes an otherwise-open endpoint return 401. A
# test that sets one directly (tests/auth_helpers.py, or a setup_module block)
# and then errors before its own cleanup runs would leak it to the next test on
# the same xdist worker — the root of the intermittent ``assert 401 == 200``
# flake. We snapshot these before each test and restore them after; see below.
_AUTH_ENV_VARS = (
    "AGENT_BOM_API_KEY",
    "AGENT_BOM_API_KEYS",
    "AGENT_BOM_ALLOW_UNAUTHENTICATED_API",
    "AGENT_BOM_TRUST_PROXY_AUTH",
    "AGENT_BOM_TRUST_PROXY_AUTH_SECRET",
    "AGENT_BOM_TRUST_PROXY_AUTH_ISSUER",
    "AGENT_BOM_OIDC_ISSUER",
    "AGENT_BOM_OIDC_TENANT_PROVIDERS_JSON",
    "AGENT_BOM_SCIM_BEARER_TOKEN",
    "AGENT_BOM_SCIM_BEARER_TOKENS_JSON",
    "AGENT_BOM_NO_AUTH_ROLE",
    "AGENT_BOM_DEMO_ESTATE",
    "AGENT_BOM_REQUIRE_SHARED_RATE_LIMIT",
    "AGENT_BOM_CONTROL_PLANE_REPLICAS",
    "AGENT_BOM_TRUSTED_PROXY_HOPS",
    "AGENT_BOM_TRUSTED_PROXY_CIDRS",
)

_api_auth_runtime_fingerprint: tuple[tuple[str, str | None], ...] | None = None


def _auth_env_fingerprint() -> tuple[tuple[str, str | None], ...]:
    return tuple((name, os.environ.get(name)) for name in _AUTH_ENV_VARS)


def _mark_api_auth_runtime_synced() -> None:
    global _api_auth_runtime_fingerprint
    _api_auth_runtime_fingerprint = _auth_env_fingerprint()


def _mark_api_auth_runtime_unsynced() -> None:
    global _api_auth_runtime_fingerprint
    _api_auth_runtime_fingerprint = None


def _sync_api_auth_after_local_fixtures() -> None:
    """Apply auth env declared by module/local fixtures before test dispatch.

    The shared autouse fixture runs before autouse fixtures declared inside a
    test module.  Those local fixtures commonly install trusted-proxy/OIDC test
    credentials.  Reconfigure only when that final auth environment differs
    from the middleware posture already built by the shared reset.
    """
    if _api_auth_runtime_fingerprint == _auth_env_fingerprint():
        return
    _sync_test_auth_config_from_env()
    from agent_bom.api import server as api_server

    api_server.configure_api(api_key=api_server._api_key)
    _mark_api_auth_runtime_synced()


@pytest.hookimpl(hookwrapper=True, trylast=True)
def pytest_fixture_setup(fixturedef: pytest.FixtureDef[Any], request: pytest.FixtureRequest):
    """Apply auth env mutations made while a fixture establishes its value."""
    del fixturedef, request
    yield
    _sync_api_auth_after_local_fixtures()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Pin the graph contract mode before any fixture, including module-scoped ones, builds a graph."""
    marker = item.get_closest_marker("graph_contract")
    os.environ["AGENT_BOM_GRAPH_CONTRACT"] = marker.args[0] if marker else "strict"


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_call(item: pytest.Item) -> None:
    """Finalize cached API auth middleware after all test fixtures are ready."""
    del item
    _sync_api_auth_after_local_fixtures()


_STORAGE_ENV_VARS = (
    "AGENT_BOM_DB",
    "AGENT_BOM_POSTGRES_URL",
    "AGENT_BOM_POSTGRES_DSN",
    "AGENT_BOM_POSTGRES_MAINTENANCE_URL",
    "AGENT_BOM_POSTGRES_MAINTENANCE_PASSWORD_FILE",
)

# Env vars that server/CLI runtime code sets as a side effect during a test body
# (e.g. binding the MCP server remotely, enabling permissive CORS). They are NOT
# auth/storage config, but if a test that triggers this code path skips its own
# cleanup the value leaks into later tests on the same worker and makes outcomes
# depend on collection order — e.g. AGENT_BOM_MCP_REMOTE_BIND leaking into
# repo_scan, which then demands an explicit host allowlist. Snapshot + revert.
_SERVER_RUNTIME_ENV_VARS = (
    "AGENT_BOM_MCP_REMOTE_BIND",
    # `serve --no-ui` sets this directly on os.environ (cli/_server.py), so it
    # must be snapshot/restored like its siblings or it leaks the dashboard gate
    # into later tests that read `_ui_disabled()` — the `/` root-route tests then
    # see 307 instead of 200 under a work-stealing distribution.
    "AGENT_BOM_NO_UI",
    "AGENT_BOM_ANALYTICS_BACKEND",
    "AGENT_BOM_CLICKHOUSE_URL",
    "AGENT_BOM_CLICKHOUSE_BUFFERED",
    "AGENT_BOM_CLICKHOUSE_FLUSH_INTERVAL",
    "AGENT_BOM_CLICKHOUSE_MAX_BATCH",
    "AGENT_BOM_CLICKHOUSE_MAX_QUEUE",
    "AGENT_BOM_PROFILE",
)


# ── Global store-singleton snapshot/restore (order-flake root cause) ─────────
# The API exposes ~35 ``set_*_store`` accessors across these modules, each of
# which mutates a process-global singleton holder. A test that swaps a backend
# via ``set_*`` and skips restoring it (e.g. on an assertion error) leaks that
# singleton into later tests on the same xdist worker — the order-dependent
# flake class behind the leaked durable job store (#3663) and NO_AUTH_ROLE
# poisoning (#3660). Rather than hand-maintain a per-store reset list (which
# goes stale as stores are added), we snapshot EVERY singleton holder in these
# modules before each test and restore it verbatim afterward, so a leaked
# ``set_*`` can never cross a test boundary. New stores added to any of these
# modules are covered automatically.
_STORE_SINGLETON_MODULES = (
    "agent_bom.api.stores",
    "agent_bom.api.tenant_graph_retention_store",
    "agent_bom.api.auth",
    "agent_bom.api.audit_log",
    "agent_bom.api.proxy_replay_store",
    "agent_bom.api.agent_identity_store",
    "agent_bom.api.connection_store",
    "agent_bom.api.drift_incident_store",
    "agent_bom.api.behaviour_profile_store",
    "agent_bom.api.cost_store",
    "agent_bom.api.webhook_store",
    "agent_bom.api.dataset_version_store",
    "agent_bom.api.evaluation_store",
    "agent_bom.api.report_job_store",
    "agent_bom.api.access_review",
    "agent_bom.api.hitl_approval_store",
    "agent_bom.api.runtime_event_store",
    "agent_bom.api.compliance_hub_store",
    # Lazily memoized on first use; without a restore one test's snapshot rows
    # (often under shared ids such as tenant-a/job-1) outlive it on the worker.
    "agent_bom.api.scan_snapshot_store",
)

# Swappable process-globals in the modules above whose identifier does not end
# in ``_store`` (case-insensitively) and so is not caught by the suffix rule.
_STORE_SINGLETON_EXTRA_NAMES = frozenset(
    {
        "_last_scan_report",  # stores.py — baseline comparison snapshot
        "_audit_log",  # audit_log.py — audit sink singleton
        "_CAPTURE_REPLAY_ENABLED",  # proxy_replay_store.py — capture toggle
    }
)

# Auth-posture constants that live-config code (server.py auth wiring) reads
# directly. ``_sync_test_auth_config_from_env`` re-derives most from env, but a
# test that assigns the module attribute directly would still leak; snapshot and
# restore them verbatim as a backstop.
_CONFIG_AUTH_CONSTANTS = ("NO_AUTH_ROLE", "DEMO_ESTATE", "API_ALLOW_UNAUTHENTICATED")


def _is_store_singleton_name(name: str) -> bool:
    return name.lower().endswith("_store") or name in _STORE_SINGLETON_EXTRA_NAMES


def _snapshot_store_singletons() -> list[tuple[Any, str, Any]]:
    """Capture every process-global store singleton so it can be restored.

    Returns (module, attr_name, value) triples. The ``set_*``/``_get_*``
    accessors themselves also end in ``_store``; functions and classes are
    skipped so only state holders (None or a store instance) are captured.
    Modules are imported eagerly so the very first test to touch a store still
    has a pristine baseline to restore to (an unimported module has no state to
    leak, but importing here closes the first-mutation gap).
    """
    snapshot: list[tuple[Any, str, Any]] = []
    for mod_path in _STORE_SINGLETON_MODULES:
        mod = sys.modules.get(mod_path)
        if mod is None:
            try:
                mod = importlib.import_module(mod_path)
            except Exception:
                continue
        try:
            members = list(vars(mod).items())
        except Exception:
            continue
        for name, value in members:
            if not _is_store_singleton_name(name):
                continue
            if inspect.isroutine(value) or inspect.isclass(value):
                continue
            if getattr(getattr(getattr(value, "_backend", value), "_pool", None), "closed", False) is True:
                # An earlier lifespan may have closed the shared pool after teardown.
                value = None
                setattr(mod, name, None)
            snapshot.append((mod, name, value))
    return snapshot


def _restore_store_singletons(snapshot: list[tuple[Any, str, Any]]) -> None:
    for mod, name, value in snapshot:
        try:
            # A restart can close the pool while the captured store stays alive.
            # Reselect its configured backend instead of reviving a dead handle.
            if getattr(getattr(getattr(value, "_backend", value), "_pool", None), "closed", False) is True:
                value = None
            setattr(mod, name, value)
        except Exception:
            pass  # best-effort isolation reset; the module may be absent in this environment


_OUTPUT_CONSOLE_BASELINE: Any = None


def _snapshot_output_console() -> Any:
    """Capture the shared Rich console the CLI renders through.

    ``console_render._console()`` resolves ``agent_bom.output.console`` at call
    time. Many tests swap this barrel attribute for a StringIO-backed capture
    console and restore it in a ``finally`` — but a test that skips its restore
    (assertion error before cleanup, or no cleanup at all) leaks the capture
    console into later CLI tests, whose output then lands in the stale console
    instead of Click's captured stdout — surfacing as empty ``result.output``
    (e.g. test_diff_quiet_prints_compact_summary asserting on missing text).
    Restore the console captured before the first test, not a per-test
    snapshot: once one test leaks, every later per-test snapshot is the leak.
    """
    global _OUTPUT_CONSOLE_BASELINE
    if _OUTPUT_CONSOLE_BASELINE is None:
        try:
            import agent_bom.output as output_mod

            _OUTPUT_CONSOLE_BASELINE = getattr(output_mod, "console", None)
        except Exception:
            return None
    return _OUTPUT_CONSOLE_BASELINE


def _restore_output_console(console_obj: Any) -> None:
    if console_obj is None:
        return
    try:
        import agent_bom.output as output_mod

        output_mod.console = console_obj
    except Exception:
        pass  # best-effort isolation reset; the module may be absent in this environment


def _snapshot_config_auth() -> dict[str, Any]:
    try:
        import agent_bom.config as config
    except Exception:
        return {}
    return {name: getattr(config, name) for name in _CONFIG_AUTH_CONSTANTS if hasattr(config, name)}


def _restore_config_auth(snapshot: dict[str, Any]) -> None:
    try:
        import agent_bom.config as config
    except Exception:
        return
    for name, value in snapshot.items():
        try:
            setattr(config, name, value)
        except Exception:
            pass  # best-effort restore of state a test may have replaced


# Scanner offline/unfixed module globals. Both the `agent_bom.scanners` package
# namespace (the re-export the OSV query path reads) and the defining
# `package_scan` module carry their own bindings; snapshot/restore both so a
# leaked flip cannot cross the test boundary.
_SCANNER_GLOBAL_TARGETS = (
    ("agent_bom.scanners", "offline_mode"),
    ("agent_bom.scanners.package_scan", "offline_mode"),
    ("agent_bom.scanners.package_scan", "include_unfixed"),
)


def _snapshot_scanner_globals() -> list[tuple[Any, str, Any]]:

    snapshot: list[tuple[Any, str, Any]] = []
    for module_name, attr in _SCANNER_GLOBAL_TARGETS:
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue
        if hasattr(module, attr):
            snapshot.append((module, attr, getattr(module, attr)))
    return snapshot


def _restore_scanner_globals(snapshot: list[tuple[Any, str, Any]]) -> None:
    for module, attr, value in snapshot:
        try:
            setattr(module, attr, value)
        except Exception:
            pass  # best-effort restore of state a test may have replaced


# Optional provider SDKs that tests fake by writing synthetic modules straight
# into `sys.modules`. Those entries outlive the test that wrote them, so under
# `--dist worksteal` a stub from one file can already be installed when an
# unrelated file starts — and a victim installer that `setdefault`s then no-ops,
# patches an orphan module, and the code under test resolves the leaked stub.
# Snapshot/restore the namespace so no test can hand one to the next.
_STUB_SDK_ROOTS = (
    "boto3",
    "botocore",
    "databricks",
    "google",
    "googleapiclient",
    "openai",
    "snowflake",
)


def _is_stub_module(module: Any) -> bool:
    """True for a hand-rolled test double, false for a genuinely imported package.

    Real packages carry an import `__spec__`; `types.ModuleType(...)` doubles and
    `MagicMock` stand-ins do not. Restoring only stubs keeps a real optional SDK
    (installed in some CI images but not others) out of the blast radius.
    """
    return not isinstance(module, types.ModuleType) or getattr(module, "__spec__", None) is None


def _snapshot_stub_sdk_modules() -> dict[str, Any]:
    return {name: module for name, module in sys.modules.copy().items() if name.split(".", 1)[0] in _STUB_SDK_ROOTS}


def _restore_stub_sdk_modules(snapshot: dict[str, Any]) -> None:
    for name in [name for name in sys.modules.copy() if name.split(".", 1)[0] in _STUB_SDK_ROOTS]:
        current = sys.modules[name]
        if name not in snapshot:
            if _is_stub_module(current):
                del sys.modules[name]
        elif current is not snapshot[name] and _is_stub_module(current):
            sys.modules[name] = snapshot[name]


def _evicted_agent_bom_submodules() -> dict[str, types.ModuleType]:
    """agent_bom submodules a parent package still holds but ``sys.modules`` lost.

    ``mock.patch.dict(sys.modules, ...)`` restores the dict by clearing it and
    re-inserting its snapshot, so an ``agent_bom`` module first imported inside
    the block vanishes from ``sys.modules`` while its parent package keeps the
    attribute. The next dotted import then builds a second module object:
    ``from agent_bom.x import y`` keeps handing out the stale one, and a patch
    on it never reaches code that imports ``agent_bom.x.y`` at call time.
    """
    evicted: dict[str, types.ModuleType] = {}
    for name, module in sys.modules.copy().items():
        if not (name == "agent_bom" or name.startswith("agent_bom.")) or not isinstance(module, types.ModuleType):
            continue
        for attr, value in list(vars(module).items()):
            if not isinstance(value, types.ModuleType):
                continue
            child = f"{name}.{attr}"
            if getattr(value, "__name__", None) == child and sys.modules.get(child) is None:
                evicted[child] = value
    return evicted


def _resync_agent_bom_submodules() -> int:
    """Re-register evicted agent_bom submodules so one import name maps to one object."""
    evicted = _evicted_agent_bom_submodules()
    for name, module in evicted.items():
        sys.modules[name] = module
    return len(evicted)


@pytest.fixture(autouse=True)
def reset_global_test_state():
    """Reset process-global caches so test order does not affect outcomes."""
    _reset_resolver_state()
    _reset_registry_state()
    _reset_identity_cache_state()
    _reset_api_runtime_state()
    _reset_durable_store_singletons()
    _reset_proxy_route_state()
    _reset_runtime_state()
    _reset_enrichment_posture_state()
    _reset_scan_warning_state()

    # Snapshot auth env AFTER module-scoped setup has run (setup_module fires
    # before this function-scoped fixture), so module-level auth env is captured
    # and preserved across the module's tests. Anything a *test body* sets is not
    # in the snapshot and is reverted on teardown below — so a test that enables
    # auth and skips its own cleanup (e.g. on an assertion error) cannot leak a
    # 401-inducing env var into the next test on the same worker.
    auth_env_snapshot = {var: os.environ.get(var) for var in _AUTH_ENV_VARS}
    storage_env_snapshot = {var: os.environ.get(var) for var in _STORAGE_ENV_VARS}
    server_env_snapshot = {var: os.environ.get(var) for var in _SERVER_RUNTIME_ENV_VARS}

    # Snapshot the pluggable store singletons and auth-config constants AFTER the
    # resets above have established a clean baseline. Any set_*_store a test body
    # performs (and skips restoring) is reverted on teardown, killing the
    # order-dependent flake class at the root.
    store_singleton_snapshot = _snapshot_store_singletons()
    config_auth_snapshot = _snapshot_config_auth()
    output_console_snapshot = _snapshot_output_console()

    # Snapshot root-logger handlers + level. Several CLI/gateway paths call
    # ``configure_logging``/``logging.basicConfig`` which ``addHandler`` to root
    # without removing existing ones, so handlers ACCUMULATE across a worker's
    # tests. A leaked handler (e.g. one writing to stdout) then contaminates a
    # later test that parses a command's stdout as JSON — an xdist-order flake.
    # Restore the exact handler set + level on teardown so no test can leak one.
    root_logger = logging.getLogger()
    logging_handlers_snapshot = root_logger.handlers[:]
    logging_level_snapshot = root_logger.level

    # Snapshot the scanner offline/unfixed module globals. `scan_packages`/
    # `query_osv_batch` read `agent_bom.scanners.offline_mode` (the re-export
    # binding) when building OSV queries; a test that flips it (directly or via a
    # scan path) and skips restoring leaks "offline" into later tests, which then
    # build zero OSV queries and see empty ecosystem/vuln results. The package_scan
    # binding + include_unfixed share the same set_*() global-mutation pattern.
    scanner_offline_snapshot = _snapshot_scanner_globals()

    # Snapshot the faked provider-SDK entries in sys.modules (see
    # _STUB_SDK_ROOTS). Taken AFTER module-scoped setup so a module-wide stub is
    # preserved across that module's tests; anything a test body installs is
    # reverted on teardown and cannot shadow the next test's own mock.
    stub_sdk_modules_snapshot = _snapshot_stub_sdk_modules()

    yield

    # Drain first: stop any scan worker thread the test left running before we
    # restore globals it may still be mutating (scanner offline flags, stores).
    _drain_scan_executor()
    _drain_graph_warmups()
    _restore_stub_sdk_modules(stub_sdk_modules_snapshot)
    _resync_agent_bom_submodules()
    root_logger.handlers[:] = logging_handlers_snapshot
    root_logger.setLevel(logging_level_snapshot)
    _restore_scanner_globals(scanner_offline_snapshot)
    _restore_store_singletons(store_singleton_snapshot)
    _restore_config_auth(config_auth_snapshot)
    _restore_output_console(output_console_snapshot)

    for var, value in {
        **auth_env_snapshot,
        **storage_env_snapshot,
        **server_env_snapshot,
    }.items():
        if value is None:
            os.environ.pop(var, None)
        else:
            os.environ[var] = value

    _reset_resolver_state()
    _reset_registry_state()
    _reset_identity_cache_state()
    _reset_api_runtime_state()
    _reset_durable_store_singletons()
    _reset_proxy_route_state()
    _reset_runtime_state()
    _reset_enrichment_posture_state()
    _reset_scan_warning_state()


@pytest.fixture
def enable_experimental_traces(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt a test into the flag-gated ``traces`` experimental feature (off by default)."""
    monkeypatch.setenv("AGENT_BOM_EXPERIMENTAL", "traces")


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    """Stop any ingest or rebuild child a test left running, so a worker never exits holding them."""
    module = sys.modules.get("agent_bom.api.push_ingest_process")
    if module is not None:
        module.shutdown_pool()
