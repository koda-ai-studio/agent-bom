"""Start the current-estate rebuild child at API start-up where rebuilds run in it.

The first push starts it otherwise. A rebuild before any push in this process
(a restart, a tenant past the prewarm cap, a cold read) would pay the child's
interpreter start, about 3 s, inside a read's wait. The child holds about
200 MiB idle, so an install with no completed scan does not start it; one that
ingests pushes holds it from its first push anyway.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from agent_bom.api import current_graph_materialize, stores
from agent_bom.api.models import JobStatus

logger = logging.getLogger(__name__)


def warm_rebuild_child_for_stored_scans(job_store: Any = None) -> bool:
    """Start the rebuild child where rebuilds run in it and a completed scan exists; never raises.

    ``job_store`` defaults to the configured store, resolved inside the guard: one that cannot open is a skipped warm-up.
    """
    try:
        job_store = stores._get_store() if job_store is None else job_store
        if not job_store.list_summary(all_tenants=True, status=JobStatus.DONE, limit=1):
            return False
        return current_graph_materialize.warm_rebuild_child()
    except Exception as exc:  # broad-except: never fail start-up; the first rebuild starts the child itself
        logger.warning("Current-estate rebuild child warm-up skipped (%s)", type(exc).__name__)
        return False


def start_in_background() -> None:
    """Run the warm-up on a daemon thread; start-up never waits for it."""
    try:
        threading.Thread(target=lambda: warm_rebuild_child_for_stored_scans(), name="rebuild-child-warm", daemon=True).start()
    except RuntimeError:
        logger.warning("Current-estate rebuild child warm-up skipped (thread_unavailable)")


__all__ = ["start_in_background", "warm_rebuild_child_for_stored_scans"]
