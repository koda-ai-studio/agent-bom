"""Start the ingest child, and the rebuild child where a rebuild can come first, at API start-up.

Otherwise the first push started them: it waited for the ingest child's
interpreter start and import (3-5 s on a hosted runner, more than a whole
25-agent ingest). One ingest child starts; a second starts only when pushes
overlap. The rebuild child starts here only when a completed scan is stored: a
restart's first rebuild (a tenant past the prewarm cap, a cold read) can then
come before any push and would pay its start inside a read's wait. Elsewhere
it starts with the first push, beside that ingest. Each idle child holds about
185 MiB; ``AGENT_BOM_PUSH_INGEST_ISOLATION=thread`` starts none.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from agent_bom.api import current_graph_materialize, stores
from agent_bom.api.models import JobStatus

logger = logging.getLogger(__name__)


def warm_children_at_start_up(job_store: Any = None) -> bool:
    """Start the children where they are used; never raises.

    ``job_store`` defaults to the configured store, resolved inside the guard.
    """
    try:
        job_store = stores._get_store() if job_store is None else job_store
        rebuild_due = bool(job_store.list_summary(all_tenants=True, status=JobStatus.DONE, limit=1))
        return current_graph_materialize.warm_children(with_rebuild=rebuild_due)
    except Exception as exc:  # broad-except: never fail start-up; the first push or rebuild starts its child itself
        logger.warning("Ingest and rebuild child warm-up skipped (%s)", type(exc).__name__)
        return False


def start_in_background() -> None:
    """Run the warm-up on a daemon thread; start-up never waits for it."""
    try:
        threading.Thread(target=warm_children_at_start_up, name="child-warm", daemon=True).start()
    except RuntimeError:
        logger.warning("Ingest and rebuild child warm-up skipped (thread_unavailable)")


__all__ = ["start_in_background", "warm_children_at_start_up"]
