"""Bootstrap a push ingest child process; imported only by the child pool's initializer.

Importing this module is the child's whole set-up: the graph file's cross-process
writer lock, the optional address-space cap, the API module (so graph-input
overlays and every other registry match the API process), and switching off the
reactions that belong to the API process (commit warm-ups and scan-evidence
announcements), which the parent runs once the child has committed.

A pool worker waits on a queue whose writing end it also holds, so it never sees
the API process die. A watchdog exits the child once it is orphaned: an
unfinished graph write rolls back, and the job is still admitted for a retry.
"""

from __future__ import annotations

import importlib
import os
import threading
import time

os.environ["AGENT_BOM_GRAPH_WRITER_PROCESS_LOCK"] = "1"

importlib.import_module("agent_bom.api.server")  # loaded for its side effects: graph-input overlays and the push handler
from agent_bom.api import graph_commit_hooks  # noqa: E402
from agent_bom.api import store as job_store_module  # noqa: E402
from agent_bom.api.push_ingest_process import CHILD_MEMORY_ENV  # noqa: E402
from agent_bom.core.settings import env_int  # noqa: E402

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
    while True:
        time.sleep(1.0)
        if os.getppid() != parent:
            os._exit(0)


_cap_memory()
threading.Thread(target=_exit_with_parent, args=(os.getppid(),), daemon=True, name="push-ingest-parent-watch").start()
graph_commit_hooks._HOOKS.clear()
job_store_module.announce_scan_evidence = lambda *_args, **_kwargs: None  # type: ignore[assignment]
