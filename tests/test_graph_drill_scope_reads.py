"""Stored top level and scope findings: the load path's exact answer, without loading the snapshot."""

from __future__ import annotations

import pytest

from agent_bom.graph.drill_materialize import materialize_drill_scopes
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.rollup import rollup_view
from agent_bom.graph.rollup_node import ScopeIndex
from agent_bom.graph.types import EntityType, RelationshipType
from tests.test_graph_drill_scopes import BUDGET, SCAN, TENANT, TestRollupEndpoint, _link, _reference, _store, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")
PAGES = [(0, None), (0, 2), (1, 3), (0, 100), (250, 10)]


@pytest.fixture(autouse=True)
def _small_budget(monkeypatch):
    from agent_bom import config

    monkeypatch.setattr(config, "GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", BUDGET)


def _estate(tenant: str = TENANT, *, overlap: bool = False, orphans: int = 0):
    graph = generate_drill_estate(tenant=tenant)
    if overlap:
        _link(graph, "app-0-0", "res-0-1-0", RelationshipType.CONTAINS)
        _link(graph, "res-0-2-3", "res-0-1-0", RelationshipType.USES)
        _link(graph, "org-0", "pkg-0-1-1", RelationshipType.USES)
    for index in range(orphans):
        severity = ("critical", "low", "")[index % 3]
        graph.add_node(
            UnifiedNode(id=f"orphan-{index:03}", entity_type=EntityType.AGENT, label=f"o{index}", severity=severity, risk_score=index % 7)
        )
    if orphans:
        graph.add_edge(UnifiedEdge(source="orphan-000", target="acct-1", relationship=RelationshipType.USES))
    return graph


class TestTopLevel:
    @pytest.mark.parametrize("shape", [{}, {"overlap": True}, {"orphans": 205}])
    def test_every_page_equals_rollup_view(self, tmp_path, shape):
        store = _store(tmp_path, _estate(**shape))
        source = store.load_rollup_graph(tenant_id=TENANT, scan_id=SCAN)
        for offset, limit in PAGES:
            stored = store.stored_top_level(tenant_id=TENANT, scan_id=SCAN, offset=offset, limit=limit)
            assert stored == rollup_view(source, offset=offset, limit=limit), (offset, limit)

    def test_any_suppression_in_the_estate_keeps_the_load_path(self, tmp_path):
        store = _store(tmp_path, _estate())
        assert store.stored_top_level(tenant_id=TENANT, scan_id=SCAN, suppressed_finding_ids=frozenset({"not-in-estate"})) is not None
        assert store.stored_top_level(tenant_id=TENANT, scan_id=SCAN, suppressed_finding_ids=frozenset({"m-3"})) is None

    def test_the_route_serves_the_top_level_without_a_load(self, tmp_path, monkeypatch):
        from starlette.testclient import TestClient

        from agent_bom.api import graph_rollup_cache
        from agent_bom.api import stores as api_stores
        from agent_bom.api.server import app
        from agent_bom.api.stores import set_graph_store

        store = _store(tmp_path, _estate("default", orphans=12))
        expected = rollup_view(store.load_rollup_graph(tenant_id="default", scan_id=SCAN), limit=50)
        original = api_stores._graph_store
        set_graph_store(store)
        graph_rollup_cache._CACHE.clear()
        try:
            calls = TestRollupEndpoint._spy_loads(None, store, monkeypatch)
            response = TestClient(app).get("/v1/graph/rollup", params={"scan_id": SCAN, "limit": 50})
        finally:
            set_graph_store(original)
            graph_rollup_cache._CACHE.clear()
        assert response.status_code == 200, response.text
        assert calls == [], calls
        generation = store.snapshot_identity(tenant_id="default", scan_id=SCAN, for_paging=True)[1]
        assert response.json() == expected | {"snapshot_generation": generation}


class TestScopeFindings:
    @pytest.mark.parametrize("overlap", [False, True])
    def test_every_stored_scope_equals_scope_index(self, tmp_path, overlap):
        graph = _estate(overlap=overlap)
        store = _store(tmp_path, graph)
        index = ScopeIndex(_reference(store))
        scopes = materialize_drill_scopes(graph)
        assert any(len(row["node_ids"]) > 1 for row in index.findings("org-0")), "fixture must share an issue across findings"
        for scope in scopes:
            stored = store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id=scope.parent_id)
            assert stored == index.findings(scope.parent_id), scope.parent_id
            excluded = tuple(child.child_id for child in scope.children[:2])
            stored = store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id=scope.parent_id, exclude_node_ids=excluded)
            assert stored == index.findings(scope.parent_id, excluded), (scope.parent_id, excluded)

    def test_exclusions_that_are_not_stored_entries_keep_the_load_path(self, tmp_path):
        store = _store(tmp_path, _estate())
        assert store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id="org-0", exclude_node_ids=("app-0-0",)) is None
        assert store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id="res-0-0-0") is None

    def test_suppression_inside_the_scope_falls_back_and_elsewhere_stays_exact(self, tmp_path):
        store = _store(tmp_path, _estate())
        suppressed = frozenset({"f-0", "m-0"})  # both under acct-0
        assert store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id="acct-0", suppressed_finding_ids=suppressed) is None
        stored = store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id="acct-1", suppressed_finding_ids=suppressed)
        assert stored == ScopeIndex(_reference(store), suppressed).findings("acct-1")

    def test_the_route_pages_a_stored_scope_without_a_load(self, tmp_path, monkeypatch):
        from starlette.testclient import TestClient

        from agent_bom.api import graph_rollup_cache
        from agent_bom.api import stores as api_stores
        from agent_bom.api.server import app
        from agent_bom.api.stores import set_graph_store

        store = _store(tmp_path, _estate("default", overlap=True))
        expected = ScopeIndex(_reference(store, "default")).findings("org-0", ("acct-2",))
        original = api_stores._graph_store
        set_graph_store(store)
        graph_rollup_cache._CACHE.clear()
        try:
            calls = TestRollupEndpoint._spy_loads(None, store, monkeypatch)
            client = TestClient(app)
            params = {"scan_id": SCAN, "node_id": "org-0", "exclude_node_id": ["acct-2"], "limit": 7}
            first = client.get("/v1/graph/scope-findings", params=params).json()
            second = client.get(
                "/v1/graph/scope-findings",
                params=params
                | {"offset": 7, "finding_revision": first["finding_revision"], "snapshot_generation": first["snapshot_generation"]},
            ).json()
        finally:
            set_graph_store(original)
            graph_rollup_cache._CACHE.clear()
        assert calls == [], calls
        assert first["total"] == len(expected) > 7
        assert first["findings"] + second["findings"] == expected[:14]


def test_first_in_graph_order_choices_follow_the_load_order_not_the_write_order(tmp_path):
    """A shared issue's label is its first finding in the loaded graph; the write order must not leak into it."""
    from agent_bom.graph.container import UnifiedGraph

    source = _estate()
    graph = UnifiedGraph(scan_id=SCAN, tenant_id=TENANT, created_at=source.created_at)
    for node in reversed(list(source.nodes.values())):
        if node.entity_type == EntityType.VULNERABILITY:
            node.label = f"{node.label} via {node.id}"
        graph.add_node(node)
    for edge in source.edges:
        graph.add_edge(edge)
    store = _store(tmp_path, graph)
    index = ScopeIndex(_reference(store))
    shared = [row for row in index.findings("org-0") if len(row["node_ids"]) > 1]
    assert shared, "fixture must share an issue across differently labelled findings"
    for parent in ("org-0", "acct-0", "app-1-1"):
        assert store.stored_scope_findings(tenant_id=TENANT, scan_id=SCAN, node_id=parent) == index.findings(parent), parent
    rows = store.stored_node_aggregates(tenant_id=TENANT, scan_id=SCAN, node_ids=["res-1-1-0", "res-1-1-1"])
    assert [row["finding_disclosure"] for row in rows] == [index.disclosure("res-1-1-0"), index.disclosure("res-1-1-1")]


@pytest.mark.parametrize("overlap", [False, True])
def test_a_store_backed_build_materializes_the_same_scopes(overlap):
    """Push ingest builds a store-backed graph, whose edges iterate but are not indexable."""
    from agent_bom.graph.store_backed import open_store_backed_unified_graph

    graph = _estate(overlap=overlap)
    with open_store_backed_unified_graph(backend="sqlite", tenant_id=TENANT, scan_id=SCAN, capacity=8, page_size=16) as stored:
        for node in graph.nodes.values():
            stored.add_node(node)
        for edge in graph.edges:
            stored.add_edge(edge)
        assert materialize_drill_scopes(stored) == materialize_drill_scopes(graph)


def test_drill_index_bytes_do_not_depend_on_the_hash_seed(tmp_path):
    """Push builds run in child processes: every process must write the same rows for the same graph."""
    import subprocess
    import sys

    script = (
        "import hashlib\n"
        "from agent_bom import config\n"
        f"config.GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET = {BUDGET}\n"
        "from tests.test_graph_drill_scopes import generate_drill_estate\n"
        "from agent_bom.graph.drill_materialize import materialize_drill_scopes\n"
        "index = materialize_drill_scopes(generate_drill_estate(tenant='t'))\n"
        "print(hashlib.sha256(repr((list(index), index.top, index.contributions)).encode()).hexdigest())\n"
    )
    digests = {
        subprocess.run(
            [sys.executable, "-c", script],
            env={**__import__("os").environ, "PYTHONHASHSEED": seed},
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        for seed in ("1", "2", "3")
    }
    assert len(digests) == 1, digests
