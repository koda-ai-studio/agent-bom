"""Stored drill scopes on both stores: full-load parity, byte-order ranking, row-level isolation, purge."""

from __future__ import annotations

import os
from contextlib import contextmanager
from uuid import uuid4

import pytest

from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode
from agent_bom.graph.drill_materialize import materialize_drill_scopes
from agent_bom.graph.rollup import ROLLUP_RELATIONSHIPS, drill_down, rollup_view
from tests.test_graph_drill_scopes import BUDGET, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")

PAGES = [(0, None), (0, 2), (1, 2), (3, 100)]
# Equal-ranked siblings whose locale order differs from byte order: "B" < "a" < "b" < "_z" < "é" only in C.
MIXED_IDS = ("b", "B", "a", "_z", "é", "A-2", "a-10", "a-9")


@pytest.fixture(autouse=True)
def _small_budget(monkeypatch):
    from agent_bom import config

    monkeypatch.setattr(config, "GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", BUDGET)


@pytest.fixture(params=["sqlite", "postgres"])
def store(request, tmp_path):
    from agent_bom.api.graph_store import SQLiteGraphStore

    if request.param == "sqlite":
        yield SQLiteGraphStore(tmp_path / "graph.db")
        return
    if not os.environ.get("AGENT_BOM_POSTGRES_URL"):
        pytest.skip("AGENT_BOM_POSTGRES_URL is required for live Postgres drill scope checks")
    from agent_bom.api.postgres_common import _new_application_pool
    from agent_bom.api.postgres_graph import PostgresGraphStore

    pool = _new_application_pool(min_size=1, max_size=2)
    try:
        yield PostgresGraphStore(pool=pool)
    finally:
        pool.close()


@contextmanager
def tenant_scope(tenant: str):
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant

    token = set_current_tenant(tenant)
    try:
        yield
    finally:
        reset_current_tenant(token)


def _ids() -> tuple[str, str]:
    return f"drill-{uuid4().hex[:10]}", f"scan-{uuid4().hex[:10]}"


def _saved(store, graph: UnifiedGraph, tenant: str, scan: str) -> UnifiedGraph:
    graph.tenant_id, graph.scan_id = tenant, scan
    with tenant_scope(tenant):
        store.save_graph(graph)
        return store.load_graph(tenant_id=tenant, scan_id=scan, relationship_types=ROLLUP_RELATIONSHIPS)


def _mixed_case_estate() -> UnifiedGraph:
    graph = UnifiedGraph(created_at="2026-11-29T00:00:00+00:00")
    graph.add_node(UnifiedNode(id="org", entity_type=EntityType.ORG, label="org"))
    for account in MIXED_IDS:
        graph.add_node(UnifiedNode(id=account, entity_type=EntityType.ACCOUNT, label=account))
        graph.add_edge(UnifiedEdge(source="org", target=account, relationship=RelationshipType.CONTAINS))
        for index in range(BUDGET + 1):
            leaf = f"{account}/r{index}"
            graph.add_node(UnifiedNode(id=leaf, entity_type=EntityType.CLOUD_RESOURCE, label=leaf, severity="high"))
            graph.add_edge(UnifiedEdge(source=account, target=leaf, relationship=RelationshipType.CONTAINS))
    return graph


def test_every_stored_scope_and_page_equals_drill_down(store):
    tenant, scan = _ids()
    graph = generate_drill_estate(tenant=tenant)
    full = _saved(store, graph, tenant, scan)
    scopes = [scope.parent_id for scope in materialize_drill_scopes(full)]
    assert {"org-0", "acct-0", "acct-1", "acct-2"} <= set(scopes)
    with tenant_scope(tenant):
        for parent in scopes:
            for offset, limit in PAGES:
                stored = store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id=parent, offset=offset, limit=limit)
                assert stored == drill_down(full, parent, offset=offset, limit=limit), (parent, offset, limit)


def test_equal_ranked_children_page_in_python_byte_order(store):
    tenant, scan = _ids()
    full = _saved(store, _mixed_case_estate(), tenant, scan)
    expected = drill_down(full, "org", limit=3)
    assert [row["id"] for row in drill_down(full, "org")["children"]] == sorted(MIXED_IDS)
    with tenant_scope(tenant):
        assert store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id="org", limit=3) == expected
        assert store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id="org", offset=3, limit=3) == drill_down(
            full, "org", offset=3, limit=3
        )


def test_suppression_under_the_scope_takes_the_load_path(store):
    tenant, scan = _ids()
    _saved(store, generate_drill_estate(tenant=tenant), tenant, scan)
    with tenant_scope(tenant):
        assert store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id="acct-0", suppressed_finding_ids=frozenset({"f-0"})) is None
        unrelated = store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id="acct-1", suppressed_finding_ids=frozenset({"f-0"}))
        assert unrelated is not None


def test_scopes_are_tenant_isolated_and_deleted_with_their_snapshot(store):
    tenant_a, scan = _ids()
    tenant_b = f"{tenant_a}-b"
    _saved(store, generate_drill_estate(tenant=tenant_a), tenant_a, scan)
    full_b = _saved(store, generate_drill_estate(tenant=tenant_b, accounts=2), tenant_b, scan)
    with tenant_scope(tenant_b):
        assert store.stored_drill_down(tenant_id=tenant_b, scan_id=scan, node_id="org-0")["summary"]["direct_child_count"] == 2
        assert _visible_scope_rows(store, scan) in (None, len(materialize_drill_scopes(full_b)) + 1)  # + the top level
    with tenant_scope(tenant_a):
        assert store.stored_drill_down(tenant_id=tenant_a, scan_id=scan, node_id="org-0")["summary"]["direct_child_count"] == 3
        store.delete_snapshot(tenant_id=tenant_a, scan_id=scan)
        assert store.stored_drill_down(tenant_id=tenant_a, scan_id=scan, node_id="org-0") is None
    with tenant_scope(tenant_b):
        assert store.stored_drill_down(tenant_id=tenant_b, scan_id=scan, node_id="org-0") is not None


def _visible_scope_rows(store, scan: str) -> int | None:
    """Rows the app role sees with no tenant predicate: row-level security alone must scope them."""
    from agent_bom.api.graph_store import SQLiteGraphStore

    if isinstance(store, SQLiteGraphStore):
        return None
    from agent_bom.api.postgres_common import _tenant_connection

    with _tenant_connection(store._pool) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM graph_drill_scopes WHERE scan_id = %s", (scan,)).fetchone()[0])


def test_stored_sibling_node_aggregates_equal_scope_index(store):
    from agent_bom.graph.rollup_node import ScopeIndex
    from agent_bom.graph.semantic_layer import semantic_layer

    tenant, scan = _ids()
    full = _saved(store, generate_drill_estate(tenant=tenant), tenant, scan)
    index = ScopeIndex(full)
    ids = ["acct-2", "acct-0", "acct-1"]
    expected = [
        {
            "node_id": node_id,
            "semantic_layer": semantic_layer(full.nodes[node_id]),
            "aggregate": index.aggregate(node_id).to_dict(),
            "finding_disclosure": index.disclosure(node_id),
        }
        for node_id in ids
    ]
    with tenant_scope(tenant):
        assert store.stored_node_aggregates(tenant_id=tenant, scan_id=scan, node_ids=ids) == expected
        assert store.stored_node_aggregates(tenant_id=tenant, scan_id=scan, node_ids=["org-0", "acct-0"]) is None
        assert store.stored_node_aggregates(tenant_id=tenant, scan_id=scan, node_ids=ids, suppressed_finding_ids=frozenset({"f-0"})) is None
    with tenant_scope(f"{tenant}-other"):
        assert store.stored_node_aggregates(tenant_id=f"{tenant}-other", scan_id=scan, node_ids=ids) is None


def test_overlapping_children_reconcile_each_page_on_both_stores(store):
    tenant, scan = _ids()
    graph = generate_drill_estate(tenant=tenant)
    graph.add_edge(UnifiedEdge(source="app-0-0", target="res-0-1-0", relationship=RelationshipType.CONTAINS))
    graph.add_edge(UnifiedEdge(source="res-0-2-3", target="res-0-1-0", relationship=RelationshipType.USES))
    full = _saved(store, graph, tenant, scan)
    assert drill_down(full, "acct-0")["aggregate_count_metadata"]["shared_descendants"] > 0
    with tenant_scope(tenant):
        for offset, limit in [*PAGES, (1, 1)]:
            stored = store.stored_drill_down(tenant_id=tenant, scan_id=scan, node_id="acct-0", offset=offset, limit=limit)
            assert stored == drill_down(full, "acct-0", offset=offset, limit=limit), (offset, limit)


def test_top_level_and_scope_findings_equal_the_load_path_on_both_stores(store):
    from agent_bom.graph.rollup_node import ScopeIndex

    tenant, scan = _ids()
    graph = generate_drill_estate(tenant=tenant)
    graph.add_edge(UnifiedEdge(source="app-0-0", target="res-0-1-0", relationship=RelationshipType.CONTAINS))
    graph.add_node(UnifiedNode(id="orphan", entity_type=EntityType.AGENT, label="orphan", severity="high"))
    full = _saved(store, graph, tenant, scan)
    index = ScopeIndex(full)
    with tenant_scope(tenant):
        for offset, limit in [*PAGES, (1, 1)]:
            assert store.stored_top_level(tenant_id=tenant, scan_id=scan, offset=offset, limit=limit) == rollup_view(
                full, offset=offset, limit=limit
            ), (offset, limit)
        for parent in ("org-0", "acct-0", "acct-1"):
            assert store.stored_scope_findings(tenant_id=tenant, scan_id=scan, node_id=parent) == index.findings(parent), parent
        excluded = ("acct-0", "acct-2")
        assert store.stored_scope_findings(tenant_id=tenant, scan_id=scan, node_id="org-0", exclude_node_ids=excluded) == index.findings(
            "org-0", excluded
        )


def test_stored_relationship_breakdown_equals_the_live_group_by_on_both_stores(store):
    """snapshot_stats serves the unfiltered breakdown stored at write time; it must equal the live count."""
    from agent_bom.api import graph_store_support

    tenant, scan = _ids()
    graph = generate_drill_estate(tenant=tenant)
    graph.add_edge(UnifiedEdge(source="res-0-0-0", target="ghost", relationship=RelationshipType.USES))
    _saved(store, graph, tenant, scan)
    graph_store_support._STATS_CACHE.clear()
    with tenant_scope(tenant):
        stored = store.snapshot_stats(tenant_id=tenant, scan_id=scan)
    present = [edge for edge in graph.edges if edge.source in graph.nodes and edge.target in graph.nodes]
    expected: dict[str, int] = {}
    for edge in present:
        expected[edge.relationship.value] = expected.get(edge.relationship.value, 0) + 1
    assert stored["relationship_types"] == expected


def test_fleet_pages_match_traversal_and_ignore_non_agent_hosting(store):
    tenant, scan = _ids()
    graph = UnifiedGraph(created_at="2026-11-29T00:00:00+00:00")
    graph.add_node(UnifiedNode(id="endpoint", entity_type=EntityType.FLEET, label="Workstation"))
    graph.add_node(UnifiedNode(id="provider", entity_type=EntityType.PROVIDER, label="Local"))
    agents = {f"agent-{i}" for i in range(10)}
    for agent in sorted(agents):
        graph.add_node(UnifiedNode(id=agent, entity_type=EntityType.AGENT, label=agent))
        graph.add_edge(UnifiedEdge(source="endpoint", target=agent, relationship=RelationshipType.HOSTS))
    graph.add_edge(UnifiedEdge(source="endpoint", target="provider", relationship=RelationshipType.HOSTS))
    full = _saved(store, graph, tenant, scan)
    with tenant_scope(tenant):
        scope = {"tenant_id": tenant, "scan_id": scan}
        assert store.stored_top_level(**scope) == rollup_view(full)
        seen = []
        for offset in range(0, 10, 3):
            page = store.stored_drill_down(**scope, node_id="endpoint", offset=offset, limit=3)
            assert page == drill_down(full, "endpoint", offset=offset, limit=3)
            seen.extend(child["id"] for child in page["children"])
        assert seen == sorted(agents)
