"""Set up a push ingest child process; :func:`initialize` runs once in each child, from the pool's initializer.

The set-up gives the child the graph file's cross-process writer lock, the
optional address-space cap, the API module (so graph-input overlays and every
other registry match the API process), and switches off the reactions that
belong to the API process (commit warm-ups and scan-evidence announcements),
which the parent runs once the child has committed.

A pool worker waits on a queue whose writing end it also holds, so it never sees
the API process die. A watchdog exits the child once it is orphaned: an
unfinished graph write rolls back, and the job is still admitted for a retry.

Importing this module changes nothing: the set-up alters process-wide state, so
it runs only when :func:`initialize` is called in a child.
"""

from __future__ import annotations

import importlib
import os
import threading
import time

from agent_bom.api import graph_commit_hooks
from agent_bom.api import store as job_store_module
from agent_bom.api.push_ingest_process import CHILD_MEMORY_ENV
from agent_bom.core.settings import env_int

try:
    import resource
except ImportError:  # pragma: no cover - Windows has no address-space limit
    resource = None  # type: ignore[assignment]


def _cap_memory() -> None:
    memory_mb = env_int(CHILD_MEMORY_ENV, 0, minimum=0, maximum=1_048_576, on_invalid="default")
    if memory_mb and resource is not None:
        limit = memory_mb * 2**20
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def _exit_with_parent(parent: int) -> None:
    while os.getppid() == parent:
        time.sleep(1.0)
    os._exit(0)


def initialize(parent: int | None = None) -> None:
    """Make this process an ingest child; call only in a child the pool started.

    ``parent`` is the API's pid as the pool saw it. The watch starts before the
    import (seconds), so an API that dies meanwhile still ends this child.
    """
    watched = os.getppid() if parent is None else parent
    threading.Thread(target=_exit_with_parent, args=(watched,), daemon=True, name="push-ingest-parent-watch").start()
    os.environ["AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK"] = "1"
    importlib.import_module("agent_bom.api.server")  # graph-input overlays and the push handler
    _cap_memory()
    graph_commit_hooks._HOOKS.clear()
    job_store_module.announce_scan_evidence = lambda *_args, **_kwargs: None  # type: ignore[assignment]


__all__ = ["initialize"]
