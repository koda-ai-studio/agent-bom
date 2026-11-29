"""The unfiltered inventory summary's counts, recorded on the snapshot row in the transaction that writes it.

``GET /v1/inventory/summary`` without filters (the investigation page's first
call) ran the inventory facet query over every asset of the snapshot, with a
finding roll-up over every edge: 6-8 s at 10^6 nodes on each cold call. The
counts depend only on the snapshot's rows, so the save runs that same query on
its own connection before it commits and stores the facets, total and finding
count beside ``relationship_counts`` and ``stats_breakdown``. Every write of a
snapshot replaces its snapshot row, so the counts can never describe other
rows. The query runs under a savepoint: if it fails, the save commits without
counts and readers keep the live query.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from agent_bom.graph.ocsf import FINDING_ENTITY_TYPES
from agent_bom.graph.types import EntityType

logger = logging.getLogger(__name__)

STAMP_VERSION = 2
ASSET_TYPE_VALUES: frozenset[str] = frozenset(t.value for t in EntityType) - frozenset(t.value for t in FINDING_ENTITY_TYPES)
_WRITE = "UPDATE graph_snapshots SET inventory_summary = {m} WHERE tenant_id = {m} AND scan_id = {m}"
_READ = "SELECT inventory_summary, created_at FROM graph_snapshots WHERE tenant_id = {m} AND scan_id = {m}"


def stamp_in_transaction(store: Any, conn: Any, *, tenant_id: str, scan_id: str, marker: str) -> None:
    """Record the unfiltered inventory counts of the snapshot this uncommitted transaction wrote."""
    conn.execute("SAVEPOINT inventory_summary_stamp")
    try:
        result = store._query_inventory_on(conn, tenant_id=tenant_id, scan_id=scan_id, asset_entity_types=set(ASSET_TYPE_VALUES), limit=1)
        payload = {
            "v": STAMP_VERSION,
            "total": int(result.get("total", 0)),
            "facets": result.get("facets", {}),
            "finding_count": int(result.get("finding_count", 0)),
        }
        conn.execute(_WRITE.format(m=marker), (json.dumps(payload, separators=(",", ":")), tenant_id, scan_id))  # nosec B608 - marker is "?" or "%s"
    except Exception as exc:  # noqa: BLE001 - optional read index; the save itself must still commit
        conn.execute("ROLLBACK TO SAVEPOINT inventory_summary_stamp")
        logger.warning("inventory summary stamp skipped: %s", type(exc).__name__)
    conn.execute("RELEASE SAVEPOINT inventory_summary_stamp")


def read_inventory_summary(conn: Any, *, tenant_id: str, scan_id: str, marker: str) -> dict[str, Any] | None:
    """The recorded counts as ``query_inventory`` returns them, or None for a snapshot written without them."""
    row = conn.execute(_READ.format(m=marker), (tenant_id, scan_id)).fetchone()  # nosec B608 - marker is "?" or "%s"
    if row is None or not row[0]:
        return None
    stamp = json.loads(row[0])
    if not isinstance(stamp, dict) or stamp.get("v") != STAMP_VERSION:
        return None
    return {
        "scan_id": scan_id,
        "created_at": str(row[1] or ""),
        "total": int(stamp["total"]),
        "facets": stamp["facets"],
        "finding_count": int(stamp["finding_count"]),
    }


async def stamped_result(store: Any, tenant_id: str, scan_id: str | None, store_call: Any) -> dict[str, Any] | None:
    """The unfiltered ``build_asset_list`` result fields the summary reads, from the store's stamp; None without one."""
    reader = getattr(store, "stored_inventory_summary", None)
    if not callable(reader):
        return None
    stamped = await store_call(reader, tenant_id=tenant_id, scan_id=scan_id or "")
    if not isinstance(stamped, dict):
        return None
    return {
        **{key: value for key, value in stamped.items() if key not in {"facets", "total"}},
        "filters": {"type": [], "search": "", "environment": "", "provider": "", "source": "", "severity": "", "min_severity": ""},
        "facets": {name: {"buckets": buckets} for name, buckets in stamped["facets"].items()},
        "facet_metadata": {"basis": "whole_query", "mode": "self_excluding", "exact": True, "scan_id": stamped.get("scan_id", "")},
    }


__all__ = ["ASSET_TYPE_VALUES", "read_inventory_summary", "stamp_in_transaction", "stamped_result"]
