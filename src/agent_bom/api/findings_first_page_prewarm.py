"""Fold the default findings page's scan rows right after an ingest commits.

The first ``GET /v1/findings`` after an ingest folded every current scan, its
lifecycle and the sort before answering: about 200 ms on a 5,000-agent estate
even with stored digests. Once a push commits, one background thread builds
that default view's rows through the read path's own function and cache keys,
so the first read finds them. A read that arrives first builds them itself and
the warm-up then joins it (same single-flight key).

Bounded and best-effort: at most one warm-up queued per tenant (repeat pushes
coalesce), one worker thread per process, never on the request path, under the
tenant's binding, marked as background work. It reuses the cross-request
finding cache, so ``AGENT_BOM_FINDING_WALK_CACHE=0`` turns it off.
"""

from __future__ import annotations

import logging
import threading

from agent_bom.api.background_exit import register_exit_wait, stopping
from agent_bom.api.compliance_hub_store import get_compliance_hub_store
from agent_bom.api.exec_read_prewarm import _warm_request
from agent_bom.api.finding_list_helpers import _DEFAULT_FINDING_STATUS
from agent_bom.api.finding_page_filters import _scan_half_rows
from agent_bom.api.finding_page_query import _finding_list_query
from agent_bom.api.finding_read_context import finding_read_scope
from agent_bom.api.finding_walk_cache import reuse_enabled
from agent_bom.api.graph_warmup_slot import warmup_slot
from agent_bom.api.tenant_worker import run_tenant_bound

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()
_PENDING: set[str] = set()
_WORKER: threading.Thread | None = None


def warm_first_page(tenant_id: str) -> None:
    """Build the default ``/v1/findings`` view's scan rows into the cross-request cache."""
    request = _warm_request(tenant_id, "/v1/findings", {})
    with finding_read_scope():
        query = _finding_list_query(
            request,
            sort="effective_reach",
            severity=None,
            status=_DEFAULT_FINDING_STATUS,
            scan_id=None,
            limit=500,
            offset=0,
            cursor=None,
            approximate_total=False,
            window_days=None,
        )
        _scan_half_rows(query, get_compliance_hub_store(), [])


def _drain() -> None:
    global _WORKER
    while True:
        with _LOCK:
            if stopping():
                _PENDING.clear()
            if not _PENDING:
                _WORKER = None
                return
            tenant_id = _PENDING.pop()
        try:
            with warmup_slot() as idle:
                if not idle or stopping():
                    continue
                run_tenant_bound(tenant_id, warm_first_page, tenant_id)
        except Exception as exc:  # noqa: BLE001 - a failed warm-up leaves the first read to build its rows
            logger.debug("findings first-page warm-up skipped: %s", type(exc).__name__)


def schedule(tenant_id: str) -> bool:
    """Queue a warm-up for ``tenant_id``; returns whether one is now pending or running."""
    global _WORKER
    if not tenant_id or not reuse_enabled() or stopping():
        return False
    register_exit_wait("findings_first_page_prewarm", wait_idle)
    with _LOCK:
        _PENDING.add(tenant_id)
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_drain, name="findings-first-page-prewarm", daemon=True)
            _WORKER.start()
    return True


def wait_idle(timeout: float) -> bool:
    """Wait for the worker to finish, at most ``timeout`` seconds; True when none is running."""
    with _LOCK:
        worker = _WORKER
    if worker is None:
        return True
    worker.join(timeout)
    return not worker.is_alive()


__all__ = ["schedule", "wait_idle", "warm_first_page"]
