"""Retry a write-ahead-log checkpoint that a reader blocked.

A bulk graph save truncates ``-wal`` right after it commits, but only when no
reader pins the log. While reads are steady that attempt fails, and with no
later write the log keeps its size: every new connection then reads through it.
Measured on a current-estate projection after a burst of pushes, a 124 MiB log
made each fresh connection's first lookup take 51 ms, and a canvas read opens
about fifteen. A failed checkpoint is retried here, briefly and without
waiting on readers or writers, until it succeeds or ``GIVE_UP_SECONDS`` pass.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path

from agent_bom.db.graph_store_write import checkpoint_wal
from agent_bom.db.graph_write_admission import graph_writer_admission

RETRY_SECONDS = 2.0
GIVE_UP_SECONDS = 600.0

_cond = threading.Condition()
_pending: dict[str, float] = {}
_worker: threading.Thread | None = None


def pending() -> set[str]:
    with _cond:
        return set(_pending)


def retry_checkpoint(db_path: str | Path) -> None:
    """Keep trying to truncate ``db_path``'s write-ahead log in the background."""
    global _worker  # noqa: PLW0603
    key = str(Path(db_path).resolve())
    with _cond:
        _pending.setdefault(key, time.monotonic() + GIVE_UP_SECONDS)
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_run, daemon=True, name="wal-checkpoint-retry")
            _worker.start()
        _cond.notify_all()


def _log_is_empty(path: str) -> bool:
    try:
        return os.path.getsize(f"{path}-wal") == 0
    except OSError:
        return True


def _attempt(path: str) -> bool:
    if _log_is_empty(path):
        return True
    try:
        # Never queue behind a writer or wait on readers: a busy log is retried later.
        with graph_writer_admission(path, timeout=0.05):
            conn = sqlite3.connect(path, timeout=0.05)
            try:
                return checkpoint_wal(conn)
            finally:
                conn.close()
    except sqlite3.Error:
        return False


def _run() -> None:
    while True:
        with _cond:
            while not _pending:
                _cond.wait()
            paths = list(_pending)
        for path in paths:
            done = _attempt(path)
            with _cond:
                if done or time.monotonic() >= _pending.get(path, 0.0):
                    _pending.pop(path, None)
        with _cond:
            if _pending:
                _cond.wait(RETRY_SECONDS)


__all__ = ["GIVE_UP_SECONDS", "RETRY_SECONDS", "pending", "retry_checkpoint"]
