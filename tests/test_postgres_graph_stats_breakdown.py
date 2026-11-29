"""Type-filtered snapshot stats from the stored breakdown equal the live queries on both stores.

Live tier for Postgres: needs ``AGENT_BOM_POSTGRES_URL`` on a migrated schema.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from agent_bom.api import graph_store_support
from tests.test_graph_stats_type_breakdown import FILTERS, _estate
from tests.test_postgres_graph_snapshot_paths import store, tenant_scope  # noqa: F401 - fixture

pytestmark = pytest.mark.graph_contract("warn")


def _set_breakdown(store, tenant: str, scan: str, value):  # noqa: F811
    from agent_bom.api.graph_store import SQLiteGraphStore

    if isinstance(store, SQLiteGraphStore):
        import sqlite3

        with sqlite3.connect(store._db_path) as conn:
            saved = conn.execute(
                "SELECT stats_breakdown FROM graph_snapshots WHERE tenant_id = ? AND scan_id = ?", (tenant, scan)
            ).fetchone()[0]
            conn.execute("UPDATE graph_snapshots SET stats_breakdown = ? WHERE tenant_id = ? AND scan_id = ?", (value, tenant, scan))
        return saved
    from agent_bom.api.postgres_common import _tenant_connection

    with tenant_scope(tenant), _tenant_connection(store._pool) as conn:
        saved = conn.execute(
            "SELECT stats_breakdown FROM graph_snapshots WHERE tenant_id = %s AND scan_id = %s", (tenant, scan)
        ).fetchone()[0]
        conn.execute("UPDATE graph_snapshots SET stats_breakdown = %s WHERE tenant_id = %s AND scan_id = %s", (value, tenant, scan))
    return saved


def test_type_filtered_stats_equal_the_live_queries(store):  # noqa: F811
    tenant, other = f"sb-{uuid4().hex[:8]}", f"sb-{uuid4().hex[:8]}"
    graph = _estate(tenant)
    scan = graph.scan_id
    smaller = _estate(other)
    for node_id in [node_id for node_id in smaller.nodes if node_id.startswith("vuln-")][:3]:
        smaller.nodes.pop(node_id)
    with tenant_scope(tenant):
        store.save_graph(graph)
    with tenant_scope(other):
        store.save_graph(smaller)
    try:
        graph_store_support._STATS_CACHE.clear()
        with tenant_scope(tenant):
            stored = [store.snapshot_stats(tenant_id=tenant, scan_id=scan, entity_types=set(types)) for types in FILTERS]
        with tenant_scope(other):
            foreign = store.snapshot_stats(tenant_id=other, scan_id=scan, entity_types={"vulnerability"})
        saved = _set_breakdown(store, tenant, scan, None)
        assert saved
        graph_store_support._STATS_CACHE.clear()
        with tenant_scope(tenant):
            live = [store.snapshot_stats(tenant_id=tenant, scan_id=scan, entity_types=set(types)) for types in FILTERS]
        assert stored == live
        assert foreign["total_nodes"] == stored[2]["total_nodes"] - 3
    finally:
        graph_store_support._STATS_CACHE.clear()
        with tenant_scope(tenant):
            store.delete_snapshot(tenant_id=tenant, scan_id=scan)
        with tenant_scope(other):
            store.delete_snapshot(tenant_id=other, scan_id=scan)


def test_a_rewrite_without_the_breakdown_never_keeps_the_previous_one(store):  # noqa: F811
    tenant = f"sb-{uuid4().hex[:8]}"
    graph = _estate(tenant)
    scan = graph.scan_id
    with tenant_scope(tenant):
        store.save_graph(graph)
        smaller = [node for node in graph.nodes.values() if node.id != "vuln-0-0-0"]
        store.save_graph_streaming(scan_id=scan, tenant_id=tenant, nodes=iter(smaller), edges=iter(list(graph.edges)))
    try:
        assert _set_breakdown(store, tenant, scan, None) is None
        graph_store_support._STATS_CACHE.clear()
        with tenant_scope(tenant):
            stats = store.snapshot_stats(tenant_id=tenant, scan_id=scan, entity_types={"vulnerability"})
        vulns = [node for node in smaller if node.entity_type.value == "vulnerability"]
        assert stats["total_nodes"] == len(vulns)
    finally:
        graph_store_support._STATS_CACHE.clear()
        with tenant_scope(tenant):
            store.delete_snapshot(tenant_id=tenant, scan_id=scan)
