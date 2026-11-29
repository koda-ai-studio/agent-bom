"""Run an admitted push's normalize, build and graph write in a spawned child process.

Building a pushed report into the graph is CPU-bound Python. In the API process
it holds the interpreter lock beside every request thread, and sqlite3 gives
that lock up on each row a reader fetches, so a reader waits behind the build
once per row: at 100,000 nodes a 0.26 s canvas read took 3 s while pushes
committed. A child has its own interpreter lock.

Children only run where every store the ingest writes is a file both processes
open from the same environment (``AGENT_BOM_DB`` SQLite job, hub and graph
stores); anywhere else the ingest stays in the API process. A child imports the
API module, so graph-input overlays and other registries match the parent, and
writes through the same stores. Children take the graph file's cross-process
writer lock (``AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK``), so the graph keeps one
writer. Reactions that live in the API process (scan-evidence announcements,
commit warm-ups, push-commit listeners) run there once the child commits.

``AGENT_BOM_PUSH_INGEST_ISOLATION=thread`` keeps every ingest in the API process.
"""

from __future__ import annotations

import importlib
import multiprocessing
import os
import threading
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from concurrent.futures.process import BrokenProcessPool
from typing import Any

from agent_bom.api import stores
from agent_bom.api.current_graph_materialize import register_child_runner, register_child_warmer
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.storage_schema import postgres_deployment_configured
from agent_bom.api.store import SQLiteJobStore
from agent_bom.core.settings import env_int, env_raw
from agent_bom.db.graph_write_admission import share_writer_lock_across_processes

ISOLATION_ENV = "AGENT_BOM_PUSH_INGEST_ISOLATION"
CHILD_TIMEOUT_ENV = "AGENT_BOM_PUSH_INGEST_CHILD_TIMEOUT_SECONDS"
CHILD_MEMORY_ENV = "AGENT_BOM_PUSH_INGEST_CHILD_MEMORY_MB"
CHILD_RECYCLE_ENV = "AGENT_BOM_PUSH_INGEST_CHILD_RECYCLE_JOBS"


class ChildIngestError(RuntimeError):
    """The child died, timed out or raised before reporting a result."""


def child_timeout_seconds() -> int:
    return env_int(CHILD_TIMEOUT_ENV, 1800, minimum=30, maximum=7200, on_invalid="default")


def _process_mode_requested() -> bool:
    return (env_raw(ISOLATION_ENV) or "process").strip().lower() != "thread"


def process_isolation_enabled() -> bool:
    """Whether admitted pushes ingest in a child: requested, and every written store is a shared SQLite file."""
    if not _process_mode_requested():
        return False
    if not env_raw("AGENT_BOM_DB") or env_raw("SNOWFLAKE_ACCOUNT") or env_raw("AGENT_BOM_GRAPH_BACKEND"):
        return False
    if postgres_deployment_configured():
        return False
    jobs = stores._get_store()
    graph = stores._graph_store
    # An in-process override (tests, embedded use) is not what a child would open.
    if not isinstance(jobs, SQLiteJobStore) or os.path.realpath(str(jobs._db_path)) != os.path.realpath(str(env_raw("AGENT_BOM_DB"))):
        return False
    return graph is None or type(graph) is SQLiteGraphStore


INGEST_POOL = "ingest"
REBUILD_POOL = "rebuild"
_pools: dict[str, ProcessPoolExecutor] = {}
_pool_lock = threading.Lock()


def _get_pool(workers: int, name: str = INGEST_POOL) -> ProcessPoolExecutor:
    with _pool_lock:
        pool = _pools.get(name)
        if pool is None:
            # Children write the graph and projection files; from now on this process takes the same lock.
            share_writer_lock_across_processes()
            recycle = env_int(CHILD_RECYCLE_ENV, 20, minimum=1, maximum=10_000, on_invalid="default")
            pool = _pools[name] = ProcessPoolExecutor(
                max_workers=workers,
                mp_context=multiprocessing.get_context("spawn"),
                # A process boundary: the child imports its set-up by name and runs it (push_ingest_child).
                initializer=_initialize_child,
                max_tasks_per_child=recycle,
            )
        return pool


def _initialize_child() -> None:
    """The pool initializer: make the new process an ingest child. Top level, so spawn can pickle it."""
    importlib.import_module("agent_bom.api.push_ingest_child").initialize()


def _discard_pool(pool: ProcessPoolExecutor, *, kill: bool) -> None:
    with _pool_lock:
        for name, held in list(_pools.items()):
            if held is pool:
                del _pools[name]
    if kill:
        for process in list(getattr(pool, "_processes", {}).values()):
            process.kill()
    pool.shutdown(wait=False, cancel_futures=True)


def shutdown_pool() -> None:
    with _pool_lock:
        pools = list(_pools.values())
    for pool in pools:
        _discard_pool(pool, kill=True)


def _run(pool: ProcessPoolExecutor, what: str, timeout: float, entry: Callable[..., Any], *args: Any) -> Any:
    try:
        return pool.submit(entry, *args).result(timeout=timeout)
    except FutureTimeoutError as exc:
        _discard_pool(pool, kill=True)
        raise ChildIngestError(f"{what} child exceeded {timeout:.0f} s") from exc
    except BrokenProcessPool as exc:
        _discard_pool(pool, kill=True)
        raise ChildIngestError(f"{what} child exited") from exc
    except Exception as exc:  # noqa: BLE001 - any child failure becomes the caller's recorded failure
        raise ChildIngestError(f"{what} child failed: {type(exc).__name__}") from exc


def run_ingest_child(
    entry: Callable[..., bool], job_id: str, tenant_id: str, *, generation: str, preexisted: bool, workers: int, timeout: float
) -> bool:
    """Run ``entry(job_id, tenant_id, generation, preexisted)`` in a child; True once the child committed the push.

    A child that dies, times out or raises is a :class:`ChildIngestError`; a
    timed-out child is killed so it cannot commit after its job was failed.
    """
    _warm_rebuild_child()
    return bool(_run(_get_pool(workers), "push ingest", timeout, entry, job_id, tenant_id, generation, preexisted))


def _warm_rebuild_child() -> None:
    """Start the rebuild child with the first push, so the first rebuild does not also pay its start-up."""
    with _pool_lock:
        if REBUILD_POOL in _pools:
            return
    _get_pool(1, REBUILD_POOL).submit(os.getpid)


def run_rebuild_child(entry: Callable[..., Any], *args: Any) -> Any:
    """Run a current-estate rebuild ``entry(*args)`` in the one rebuild child; failures raise :class:`ChildIngestError`."""
    return _run(_get_pool(1, REBUILD_POOL), "current-estate rebuild", child_timeout_seconds(), entry, *args)


def _rebuild_in_child_where_isolated(entry: Callable[..., Any], *args: Any) -> Any:
    """The current-estate rebuild's runner: the rebuild child where pushes ingest in children, else None."""
    return run_rebuild_child(entry, *args) if process_isolation_enabled() else None


def _warm_rebuild_child_where_isolated() -> bool:
    """Start the rebuild child where rebuilds run in it; one idle child, the one the first push would start."""
    if not process_isolation_enabled():
        return False
    _warm_rebuild_child()
    return True


register_child_runner(_rebuild_in_child_where_isolated)
register_child_warmer(_warm_rebuild_child_where_isolated)


def pool_workers() -> dict[str, Any]:
    """Live child pids per pool, for diagnostics and tests; ``pids`` lists every pool's."""
    with _pool_lock:
        pools = dict(_pools)
    by_pool = {name: sorted(getattr(pool, "_processes", {}) or {}) for name, pool in pools.items()}
    return {"pids": sorted(pid for pids in by_pool.values() for pid in pids), "pools": by_pool}


__all__ = [
    "CHILD_MEMORY_ENV",
    "ChildIngestError",
    "child_timeout_seconds",
    "pool_workers",
    "process_isolation_enabled",
    "run_ingest_child",
    "run_rebuild_child",
    "shutdown_pool",
]
