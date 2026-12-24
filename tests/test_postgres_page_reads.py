"""The graph page's batched reads answer on PostgreSQL exactly as their one-by-one forms do.

``first_incident_edges`` must pick, per node, the edge a ``limit=1`` incident
read picks, and ``node_rank_fields`` must carry the fields a hydrated node
ranks on, on a database migrated by Alembic and under row-level security.

Live tier: needs ``AGENT_BOM_POSTGRES_ADMIN_URL`` and ``AGENT_BOM_POSTGRES_URL``.
"""

from __future__ import annotations

import asyncio

from agent_bom.api.graph_page_stack import page_agent_stack
from tests.api.test_graph_page_anchor_reads import _hub_graph, _key
from tests.api.test_graph_page_stack_ranking import _counting, _FullHydrationOnly, _summary
from tests.api.test_graph_page_stack_ranking import _graph as _stack_graph
from tests.test_postgres_migrated_graph_parity import migrated_fresh_database  # noqa: F401
from tests.test_postgres_migrated_graph_parity import pytestmark as pytestmark


def _bound(tenant: str):  # noqa: ANN202
    from agent_bom.api.postgres_common import set_current_tenant

    return set_current_tenant(tenant)


def _store(*graphs):  # noqa: ANN002, ANN202
    from agent_bom.api.postgres_common import reset_current_tenant
    from agent_bom.api.postgres_graph import PostgresGraphStore

    store = PostgresGraphStore()
    for graph in graphs:
        token = _bound(graph.tenant_id)
        try:
            store.save_graph(graph)
        finally:
            reset_current_tenant(token)
    return store


def test_postgres_first_incident_edges_match_one_read_per_node(migrated_fresh_database) -> None:  # noqa: F811
    from agent_bom.api.postgres_common import reset_current_tenant

    store = _store(_hub_graph("tenant-a"), _hub_graph("tenant-b"), _hub_graph("tenant-a", "later"))
    nodes = {f"vuln:hub-{hub}" for hub in range(6)} | {"pkg:lib-2-007", "vuln:lonely", "vuln:missing"}
    token = _bound("tenant-a")
    try:
        batched = dict(store.first_incident_edges(tenant_id="tenant-a", scan_id="estate", node_ids=nodes))
        one_by_one = {
            node: store.edges_for_node_ids(tenant_id="tenant-a", scan_id="estate", node_ids={node}, limit=1) for node in sorted(nodes)
        }
    finally:
        reset_current_tenant(token)
    assert batched
    assert all(edge.evidence["scope"] == ["tenant-a", "estate"] for edge in batched.values())
    assert {node: _key(edge) for node, edge in batched.items()} == {node: _key(found[0]) for node, found in one_by_one.items() if found}
    token = _bound("tenant-c")
    try:
        assert store.first_incident_edges(tenant_id="tenant-c", scan_id="estate", node_ids={"vuln:hub-0"}) == []
    finally:
        reset_current_tenant(token)


def test_postgres_ranked_stack_equals_full_hydration(migrated_fresh_database) -> None:  # noqa: F811
    from agent_bom.api.postgres_common import reset_current_tenant

    store = _store(_stack_graph("tenant-a"), _stack_graph("tenant-b"))
    token = _bound("tenant-a")
    try:
        page = store.nodes_by_ids(tenant_id="tenant-a", scan_id="estate", node_ids={"vuln:CVE-1"})
        rank = store.node_rank_fields(tenant_id="tenant-a", scan_id="estate", node_ids={"pkg:lib-1", "pkg:missing"})
        full_rows: list[int] = []
        full = asyncio.run(
            page_agent_stack(
                _FullHydrationOnly(store), scan_id="estate", tenant_id="tenant-a", page_nodes=page, call_store=_counting(store, full_rows)
            )
        )
        ranked_rows: list[int] = []
        ranked = asyncio.run(
            page_agent_stack(store, scan_id="estate", tenant_id="tenant-a", page_nodes=page, call_store=_counting(store, ranked_rows))
        )
    finally:
        reset_current_tenant(token)
    assert rank == [("pkg:lib-1", "package", 1.0)]
    assert _summary(ranked) == _summary(full)
    assert sum(ranked_rows) < sum(full_rows)


def test_postgres_one_edge_statement_for_the_entire_anchor_set(migrated_fresh_database, monkeypatch) -> None:  # noqa: F811
    import psycopg

    from agent_bom.api.postgres_common import reset_current_tenant

    store = _store(_hub_graph("tenant-a"))
    token = _bound("tenant-a")
    calls = []
    execute = psycopg.Connection.execute

    def counted(self, query, *args, **kwargs):
        if "from graph_edges" in str(query).lower():
            calls.append(1)
        return execute(self, query, *args, **kwargs)

    monkeypatch.setattr(psycopg.Connection, "execute", counted)
    try:
        nodes = {f"vuln:hub-{i}" for i in range(6)} | {"pkg:lib-0-000", "vuln:lonely"}
        found = store.first_incident_edges(tenant_id="tenant-a", scan_id="estate", node_ids=nodes)
        assert len(found) == 7
        assert len(calls) == 1
    finally:
        reset_current_tenant(token)
