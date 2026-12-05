"""Start the ingest and rebuild children at API start-up where pushes ingest in children.

Otherwise the first push started them: it waited for the ingest child's
interpreter start and import (3-5 s on a hosted runner, more than a whole
25-agent ingest), and a rebuild before any push (a restart, a tenant past the
prewarm cap, a cold read) paid the rebuild child's inside a read's wait. Each
child holds about 200 MiB idle; ``AGENT_BOM_PUSH_INGEST_ISOLATION=thread``
starts none.
"""

from __future__ import annotations

import logging
import threading

from agent_bom.api import current_graph_materialize

logger = logging.getLogger(__name__)


def warm_children_at_start_up() -> bool:
    """Start the children where they are used; never raises."""
    try:
        return current_graph_materialize.warm_children()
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
