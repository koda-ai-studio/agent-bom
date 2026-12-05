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
import time
from collections.abc import Callable
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from concurrent.futures import wait as futures_wait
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
CONCURRENCY_ENV = "AGENT_BOM_PUSH_INGEST_CONCURRENCY"
CHILD_READY_ENV = "AGENT_BOM_PUSH_INGEST_CHILD_READY_SECONDS"


class ChildIngestError(RuntimeError):
    """The child died, timed out or raised before reporting a result."""


def child_timeout_seconds() -> int:
    return env_int(CHILD_TIMEOUT_ENV, 1800, minimum=30, maximum=7200, on_invalid="default")


def ingest_workers() -> int:
    """Children in the ingest pool: two build while a third push waits; graph writes stay single."""
    return env_int(CONCURRENCY_ENV, 2, minimum=1, maximum=16, on_invalid="default")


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
_tasks: dict[str, int] = {}
_spawned: dict[str, int] = {}
_warming: list[Future[Any]] = []
_warm_started_at: list[float] = []
# Pools past their recycle count, with their children: shutdown drops the pool's own references to them.
_retiring: dict[ProcessPoolExecutor, list[Any]] = {}
_pool_lock = threading.Lock()
_count_lock = threading.Lock()
# Each pool's start-up no-op: a task queued while it runs would make the pool start a second child.
_pool_warm: dict[ProcessPoolExecutor, Future[Any]] = {}


class _CountingPool(ProcessPoolExecutor):
    """A pool that counts the children it starts, including those it starts on demand."""

    def __init__(self, name: str, **kwargs: Any) -> None:
        self._pool_name = name
        super().__init__(**kwargs)

    def _spawn_process(self) -> None:
        super()._spawn_process()  # type: ignore[misc]
        with _count_lock:
            _spawned[self._pool_name] = _spawned.get(self._pool_name, 0) + 1


def _recycle_after() -> int:
    return env_int(CHILD_RECYCLE_ENV, 20, minimum=1, maximum=10_000, on_invalid="default")


def _start_pool(name: str, workers: int) -> ProcessPoolExecutor:
    """A new pool whose children start importing now; call with ``_pool_lock`` held."""
    # Children write the graph and projection files; from now on this process takes the same lock.
    share_writer_lock_across_processes()
    pool = _pools[name] = _CountingPool(
        name,
        max_workers=workers,
        mp_context=multiprocessing.get_context("spawn"),
        # A process boundary: the child imports its set-up by name and runs it (push_ingest_child).
        initializer=_initialize_child,
        initargs=(os.getpid(),),
    )
    _tasks[name] = 0
    # One idle child (about 185 MiB) per pool; the pool starts more only when tasks overlap.
    # The no-op completes once the child's initializer has run.
    _warming[:] = [future for future in _warming if not future.done()]
    warm = pool.submit(os.getpid)
    _warming.append(warm)
    _pool_warm[pool] = warm
    return pool


def _get_pool(workers: int, name: str = INGEST_POOL) -> ProcessPoolExecutor:
    with _pool_lock:
        return _pools.get(name) or _start_pool(name, workers)


def _submit(name: str, workers: int, entry: Callable[..., Any], *args: Any) -> tuple[ProcessPoolExecutor, Future[Any]]:
    """Queue ``entry(*args)`` in pool ``name``; the task that reaches the recycle count also starts the successor pool.

    Children are recycled to return memory a long ingest fragmented. The
    successor starts importing beside the old child's last task, and the old
    pool exits once that task is done, so no later task waits on a start.
    """
    with _pool_lock:
        warm = _pool_warm.get(_pools.get(name) or _start_pool(name, workers))
    if warm is not None:
        # The task would wait for this child's import anyway; waiting here keeps the pool at one child.
        futures_wait([warm], timeout=child_timeout_seconds())
    with _pool_lock:
        pool = _pools.get(name) or _start_pool(name, workers)
        _pool_warm.pop(pool, None)
        future = pool.submit(entry, *args)
        _tasks[name] += 1
        if _tasks[name] >= _recycle_after() * workers:
            _start_pool(name, workers)
            for held, children in list(_retiring.items()):
                if not any(child.is_alive() for child in children):
                    del _retiring[held]
            _retiring[pool] = _children(pool)
            pool.shutdown(wait=False)
    return pool, future


def _initialize_child(parent: int) -> None:
    """The pool initializer: make the new process an ingest child of ``parent``. Top level, so spawn can pickle it."""
    importlib.import_module("agent_bom.api.push_ingest_child").initialize(parent)


def _children(pool: ProcessPoolExecutor) -> list[Any]:
    return list((getattr(pool, "_processes", None) or {}).values())


def _discard_pool(pool: ProcessPoolExecutor, *, kill: bool) -> None:
    with _pool_lock:
        for name, held in list(_pools.items()):
            if held is pool:
                del _pools[name]
        children = _retiring.pop(pool, None) or _children(pool)
        _pool_warm.pop(pool, None)
    if kill:
        for process in children:
            try:
                process.kill()
            except (OSError, ValueError):  # already reaped, or its handle closed
                pass
    pool.shutdown(wait=False, cancel_futures=True)


def shutdown_pool() -> None:
    with _pool_lock:
        pools = [*_pools.values(), *_retiring]
        _warming.clear()
        _warm_started_at.clear()
    with _count_lock:
        _spawned.clear()
    for pool in pools:
        _discard_pool(pool, kill=True)


def _result(pool: ProcessPoolExecutor, future: Future[Any], what: str, timeout: float) -> Any:
    try:
        return future.result(timeout=timeout)
    except FutureTimeoutError as exc:
        _discard_pool(pool, kill=True)
        raise ChildIngestError(f"{what} child exceeded {timeout:.0f} s") from exc
    except BrokenProcessPool as exc:
        _discard_pool(pool, kill=True)
        raise ChildIngestError(f"{what} child exited") from exc
    except Exception as exc:  # noqa: BLE001 - any child failure becomes the caller's recorded failure
        raise ChildIngestError(f"{what} child failed: {type(exc).__name__}") from exc


def run_in_pool(
    name: str, workers: int, entry: Callable[..., Any], *args: Any, what: str = "push ingest", timeout: float | None = None
) -> Any:
    """Run ``entry(*args)`` in a child of pool ``name``; failures raise :class:`ChildIngestError`."""
    pool, future = _submit(name, workers, entry, *args)
    return _result(pool, future, what, child_timeout_seconds() if timeout is None else timeout)


def run_ingest_child(
    entry: Callable[..., bool], job_id: str, tenant_id: str, *, generation: str, preexisted: bool, workers: int, timeout: float
) -> bool:
    """Run ``entry(job_id, tenant_id, generation, preexisted)`` in a child; True once the child committed the push.

    A child that dies, times out or raises is a :class:`ChildIngestError`; a
    timed-out child is killed so it cannot commit after its job was failed.
    """
    _warm_rebuild_child()
    return bool(run_in_pool(INGEST_POOL, workers, entry, job_id, tenant_id, generation, preexisted, timeout=timeout))


def _warm_rebuild_child() -> None:
    """Start the rebuild child with the first push, so the first rebuild does not also pay its start-up."""
    _get_pool(1, REBUILD_POOL)


def warm_children(*, with_rebuild: bool = False) -> bool:
    """Start one ingest child now where pushes ingest in children, and the rebuild child when asked; never waits.

    Each idle child holds about 185 MiB; in exchange the first push does not pay
    the interpreter start (3-5 s). The rebuild child otherwise starts with the
    first push, beside its ingest, and is ready before that ingest commits.
    """
    if not process_isolation_enabled():
        return False
    with _pool_lock:
        if not _warm_started_at:
            _warm_started_at.append(time.monotonic())
    _get_pool(ingest_workers(), INGEST_POOL)
    if with_rebuild:
        _warm_rebuild_child()
    return True


def children_starting() -> bool:
    """Whether readiness should wait: start-up children are still importing, inside their readiness bound."""
    bound = env_int(CHILD_READY_ENV, 60, minimum=0, maximum=600, on_invalid="default")
    with _pool_lock:
        if not _warm_started_at or time.monotonic() - _warm_started_at[0] >= bound:
            return False
        return any(not future.done() for future in _warming)


def children_ready(timeout: float) -> bool:
    """Whether every started child finished its set-up within ``timeout`` seconds (diagnostics and tests)."""
    with _pool_lock:
        pending = list(_warming)
    try:
        for future in pending:
            future.result(timeout=timeout)
    except Exception:  # noqa: BLE001 - a child that failed to start is not ready
        return False
    return True


def spawn_counts() -> dict[str, int]:
    """Children started per pool since the last :func:`shutdown_pool`."""
    with _count_lock:
        return dict(_spawned)


def run_rebuild_child(entry: Callable[..., Any], *args: Any) -> Any:
    """Run a current-estate rebuild ``entry(*args)`` in the one rebuild child; failures raise :class:`ChildIngestError`."""
    return run_in_pool(REBUILD_POOL, 1, entry, *args, what="current-estate rebuild")


def _rebuild_in_child_where_isolated(entry: Callable[..., Any], *args: Any) -> Any:
    """The current-estate rebuild's runner: the rebuild child where pushes ingest in children, else None."""
    return run_rebuild_child(entry, *args) if process_isolation_enabled() else None


def _warm_children_where_isolated(*, with_rebuild: bool = False) -> bool:
    """The start-up warmer: an ingest child, and the rebuild child when asked, where pushes ingest in children."""
    return warm_children(with_rebuild=with_rebuild)


register_child_runner(_rebuild_in_child_where_isolated)
register_child_warmer(_warm_children_where_isolated)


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
    "children_ready",
    "children_starting",
    "pool_workers",
    "process_isolation_enabled",
    "run_ingest_child",
    "run_in_pool",
    "run_rebuild_child",
    "shutdown_pool",
    "spawn_counts",
    "warm_children",
]
