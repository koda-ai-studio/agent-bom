"""The inventory summary stamp on both stores: equal to the live query, per tenant, never served stale.

Live tier for Postgres: needs ``AGENT_BOM_POSTGRES_URL`` on a migrated schema.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from agent_bom.api.inventory_summary_stamp import ASSET_TYPE_VALUES
from tests.test_graph_drill_scopes import generate_drill_estate
from tests.test_postgres_graph_snapshot_paths import store, tenant_scope  # noqa: F401 - fixture

pytestmark = pytest.mark.graph_contract("warn")


def _live(store, tenant: str, scan: str) -> dict:  # noqa: F811
    result = store.query_inventory(tenant_id=tenant, scan_id=scan, asset_entity_types=set(ASSET_TYPE_VALUES), limit=1)
    return {key: result[key] for key in ("scan_id", "created_at", "total", "facets", "finding_count")}


def _execute(store, tenant: str, sql: str, params: tuple) -> None:  # noqa: F811
    from agent_bom.api.graph_store import SQLiteGraphStore

    if isinstance(store, SQLiteGraphStore):
        import sqlite3

        with sqlite3.connect(store._db_path) as conn:
            conn.execute(sql, params)
        return
    from agent_bom.api.postgres_common import _tenant_connection

    with tenant_scope(tenant), _tenant_connection(store._pool) as conn:
        conn.execute(sql.replace("?", "%s"), params)


def test_the_stamp_equals_the_live_query_per_tenant_and_goes_stale_on_rewrite(store):  # noqa: F811
    tenant, other = f"is-{uuid4().hex[:8]}", f"is-{uuid4().hex[:8]}"
    graph, smaller = generate_drill_estate(tenant=tenant), generate_drill_estate(tenant=other, accounts=1)
    scan = graph.scan_id
    with tenant_scope(tenant):
        store.save_graph(graph)
    with tenant_scope(other):
        store.save_graph(smaller)
    try:
        with tenant_scope(tenant):
            stamped, live = store.stored_inventory_summary(tenant_id=tenant, scan_id=scan), _live(store, tenant, scan)
            latest = store.stored_inventory_summary(tenant_id=tenant)
        with tenant_scope(other):
            foreign = store.stored_inventory_summary(tenant_id=other, scan_id=scan)
            foreign_live = _live(store, other, scan)
        assert stamped == live == latest
        assert foreign == foreign_live and foreign["total"] < stamped["total"]
        _execute(store, tenant, "UPDATE graph_snapshots SET read_revision = ? WHERE tenant_id = ? AND scan_id = ?", ("moved", tenant, scan))
        with tenant_scope(tenant):
            assert store.stored_inventory_summary(tenant_id=tenant, scan_id=scan) is None
    finally:
        with tenant_scope(tenant):
            store.delete_snapshot(tenant_id=tenant, scan_id=scan)
        with tenant_scope(other):
            store.delete_snapshot(tenant_id=other, scan_id=scan)
