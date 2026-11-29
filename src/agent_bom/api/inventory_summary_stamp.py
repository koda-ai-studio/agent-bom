"""The unfiltered inventory summary's counts, stamped on the snapshot row right after it commits.

``GET /v1/inventory/summary`` without filters (the investigation page's first
call) ran the inventory facet query over every asset of the snapshot, with a
finding roll-up over every edge: 6-8 s at 10^6 nodes on each cold call. The
counts depend only on the snapshot's rows, so the store that wrote them runs
that same query once after commit and records the facets, total and finding
count with the ``read_revision`` it read. A reader uses the stamp only while
the snapshot row still carries that revision; any rewrite issues a new one, so
a stale stamp is never served and readers fall back to the live query.
"""

from __future__ import annotations

import json
from typing import Any

from agent_bom.db.graph_revision import read_snapshot_identity
from agent_bom.graph.ocsf import FINDING_ENTITY_TYPES
from agent_bom.graph.types import EntityType

STAMP_VERSION = 1
ASSET_TYPE_VALUES: frozenset[str] = frozenset(t.value for t in EntityType) - frozenset(t.value for t in FINDING_ENTITY_TYPES)
_WRITE = "UPDATE graph_snapshots SET inventory_summary = {m} WHERE tenant_id = {m} AND scan_id = {m} AND read_revision = {m}"
_READ = "SELECT inventory_summary, read_revision, created_at FROM graph_snapshots WHERE tenant_id = {m} AND scan_id = {m}"


def stamp_inventory_summary(store: Any, conn_factory: Any, *, tenant_id: str, scan_id: str, marker: str) -> bool:
    """Run the unfiltered inventory query and record its counts under the revision it read; False when it moved."""
    with conn_factory() as conn:
        before = read_snapshot_identity(conn, tenant_id, scan_id, True, marker)[1]
    if not before:
        return False
    result = store.query_inventory(tenant_id=tenant_id, scan_id=scan_id, asset_entity_types=set(ASSET_TYPE_VALUES), limit=1)
    payload = json.dumps(
        {
            "v": STAMP_VERSION,
            "revision": before,
            "total": int(result.get("total", 0)),
            "facets": result.get("facets", {}),
            "finding_count": int(result.get("finding_count", 0)),
        },
        separators=(",", ":"),
    )
    with conn_factory() as conn:
        # Written only while the row still carries the revision read before the query.
        if read_snapshot_identity(conn, tenant_id, scan_id, True, marker)[1] != before:
            return False
        conn.execute(_WRITE.format(m=marker), (payload, tenant_id, scan_id, before))  # nosec B608 - marker is "?" or "%s"
        if marker == "?":
            conn.commit()
    return True


def read_inventory_summary(conn: Any, *, tenant_id: str, scan_id: str, marker: str) -> dict[str, Any] | None:
    """The stamped counts as ``query_inventory`` returns them, or None when the stamp is absent or stale."""
    row = conn.execute(_READ.format(m=marker), (tenant_id, scan_id)).fetchone()  # nosec B608 - marker is "?" or "%s"
    if row is None or not row[0]:
        return None
    stamp = json.loads(row[0])
    if not isinstance(stamp, dict) or stamp.get("v") != STAMP_VERSION or stamp.get("revision") != str(row[1]):
        return None
    return {
        "scan_id": scan_id,
        "created_at": str(row[2] or ""),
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


__all__ = ["ASSET_TYPE_VALUES", "read_inventory_summary", "stamp_inventory_summary", "stamped_result"]
