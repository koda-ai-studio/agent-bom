"""Bounded FIFO admission for same-process SQLite graph writers.

SQLite still coordinates separate processes. This queue prevents a hot local
writer from repeatedly winning connection/bootstrap locks ahead of waiters.
Initialized WAL readers do not enter this queue.

A process that shares a graph file with sibling writer processes (the push
ingest children) sets ``AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK=1``: its outermost
admission then also holds an advisory lock beside the database file, so those
processes write one at a time too, within the same wait.

A request-path writer gives up after its timeout so a caller is never held
open. A background writer whose work was already accepted (an async push)
widens that wait with :func:`graph_writer_patience`: failing an admitted job
because other admitted jobs are writing turns a burst into lost ingests.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from weakref import WeakValueDictionary

from agent_bom.core.file_lock import UNSUPPORTED_LOCK_ERRNOS, lock_file_descriptor, unlock_file_descriptor
from agent_bom.core.settings import env_bool


class _WriterQueue:
    def __init__(self) -> None:
        self.condition = threading.Condition()
        self.waiters: deque[object] = deque()
        self.owner: int | None = None
        self.depth = 0

    @contextmanager
    def enter(self, timeout: float) -> Iterator[None]:
        identity = threading.get_ident()
        deadline = time.monotonic() + timeout
        with self.condition:
            if self.owner == identity:
                self.depth += 1
            else:
                ticket = object()
                self.waiters.append(ticket)
                admitted = False
                try:
                    while self.owner is not None or self.waiters[0] is not ticket:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise _admission_timed_out()
                        self.condition.wait(remaining)
                    self.waiters.popleft()
                    self.owner, self.depth = identity, 1
                    admitted = True
                finally:
                    if not admitted:
                        self.waiters.remove(ticket)
                        self.condition.notify_all()
        try:
            yield
        finally:
            with self.condition:
                self.depth -= 1
                if not self.depth:
                    self.owner = None
                    self.condition.notify_all()


_patience: ContextVar[float | None] = ContextVar("graph_writer_patience", default=None)


@contextmanager
def graph_writer_patience(seconds: float) -> Iterator[None]:
    """Let graph writers in this context wait up to ``seconds`` for their turn."""
    token = _patience.set(float(seconds))
    try:
        yield
    finally:
        _patience.reset(token)


def admission_timeout(timeout: float) -> float:
    """The wait a writer gets: its own timeout, widened (never shortened) by patience."""
    patience = _patience.get()
    return timeout if patience is None else max(timeout, patience)


_registry_lock = threading.Lock()
_queues: WeakValueDictionary[str, _WriterQueue] = WeakValueDictionary()


def _reset_after_fork() -> None:
    # A child must never inherit a queue owned by a vanished parent thread.
    global _registry_lock, _queues
    _registry_lock = threading.Lock()
    _queues = WeakValueDictionary()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


@contextmanager
def graph_writer_admission(db_path: str | Path, *, timeout: float = 10.0) -> Iterator[None]:
    """Queue by resolved file path; retain SQLite's bounded contention failure."""
    if str(db_path) == ":memory:":
        yield
        return
    key = str(Path(db_path).resolve())
    with _registry_lock:
        queue = _queues.get(key)
        if queue is None:
            queue = _WriterQueue()
            _queues[key] = queue
    wait = admission_timeout(timeout)
    deadline = time.monotonic() + wait
    with queue.enter(wait):
        if queue.depth > 1 or not _process_lock_enabled():
            yield
            return
        with _process_writer_lock(key, deadline):
            yield


PROCESS_LOCK_ENV = "AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK"


_shared_across_processes = False


def share_writer_lock_across_processes() -> None:
    """From now on this process's graph writers also take the cross-process lock (it started writer children)."""
    global _shared_across_processes  # noqa: PLW0603
    _shared_across_processes = True


def _process_lock_enabled() -> bool:
    return _shared_across_processes or env_bool(PROCESS_LOCK_ENV, False, on_invalid="default")


def _admission_timed_out() -> sqlite3.OperationalError:
    error = sqlite3.OperationalError("Graph writer admission timed out")
    error.sqlite_errorcode = sqlite3.SQLITE_BUSY
    error.sqlite_errorname = "SQLITE_BUSY"
    return error


@contextmanager
def _process_writer_lock(key: str, deadline: float) -> Iterator[None]:
    """Hold the cross-process writer lock beside ``key``; poll it until ``deadline``."""
    fd = os.open(f"{key}.writer-lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        while True:
            try:
                lock_file_descriptor(fd, blocking=False)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise _admission_timed_out() from None
                time.sleep(0.05)
            except OSError as exc:
                if exc.errno not in UNSUPPORTED_LOCK_ERRNOS:
                    raise
                # No advisory locks on this filesystem: SQLite's own locking still applies.
                yield
                return
        try:
            yield
        finally:
            unlock_file_descriptor(fd)
    finally:
        os.close(fd)
