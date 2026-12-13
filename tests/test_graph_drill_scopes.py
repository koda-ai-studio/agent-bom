"""Write-time drill scopes must answer exactly what ``drill_down`` over the full snapshot answers.

A drill into a scope larger than the drill budget loads the whole snapshot.
The snapshot write now stores those scopes' per-child roll-ups; these tests
hold the stored answer to the full-load answer for every materialized scope
and page, and pin each case that must keep the load path instead.
"""

from __future__ import annotations

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.db.graph_drill_scopes import DRILL_SCOPE_TABLES
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.drill_materialize import materialize_drill_scopes
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.rollup import ROLLUP_RELATIONSHIPS, drill_down
from agent_bom.graph.rollup_node import ScopeIndex
from agent_bom.graph.types import EntityType, RelationshipType

pytestmark = pytest.mark.graph_contract("warn")

TENANT = "drill-tenant"
SCAN = "drill-scan"
BUDGET = 6
SEVERITIES = ("critical", "high", "medium", "low", "")


@pytest.fixture(autouse=True)
def _small_budget(monkeypatch):
    from agent_bom import config

    monkeypatch.setattr(config, "GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", BUDGET)


def _add(graph: UnifiedGraph, node_id: str, entity_type: EntityType, **kwargs) -> None:
    graph.add_node(UnifiedNode(id=node_id, entity_type=entity_type, label=kwargs.pop("label", node_id), **kwargs))


def _link(graph: UnifiedGraph, source: str, target: str, relationship: RelationshipType) -> None:
    graph.add_edge(UnifiedEdge(source=source, target=target, relationship=relationship))


def generate_drill_estate(*, tenant: str = TENANT, accounts: int = 3, apps: int = 3, resources: int = 4) -> UnifiedGraph:
    """org -> account -> application -> resource -> findings, with every fact a roll-up reads.

    Shared advisories across accounts, package-held findings with per-asset
    occurrences, exposure and toxic flags, OWNS containment, cross-application
    relationships and context attributes that name other nodes.
    """
    graph = UnifiedGraph(scan_id=SCAN, tenant_id=tenant, created_at="2026-11-29T00:00:00+00:00")
    _add(graph, "org-0", EntityType.ORG)
    for a in range(accounts):
        acct = f"acct-{a}"
        _add(graph, acct, EntityType.ACCOUNT, attributes={"cloud_provider": "aws"})
        _link(graph, "org-0", acct, RelationshipType.CONTAINS)
        owned = f"owned-{a}"
        _add(graph, owned, EntityType.CLOUD_RESOURCE, severity="high", attributes={"publicly_accessible": True, "account_id": acct})
        _link(graph, acct, owned, RelationshipType.OWNS)
        # One finding under the owned resource: a scope whose disclosure names its sole finding.
        _add(
            graph,
            f"owned-mis-{a}",
            EntityType.MISCONFIGURATION,
            label=f"public bucket {a}",
            severity="high",
            attributes={"finding_id": f"o-{a}"},
        )
        _link(graph, owned, f"owned-mis-{a}", RelationshipType.CONTAINS)
        for p in range(apps):
            app = f"app-{a}-{p}"
            _add(graph, app, EntityType.APPLICATION, attributes={"environment": "prod"})
            _link(graph, acct, app, RelationshipType.CONTAINS)
            for r in range(resources):
                index = (a * apps + p) * resources + r
                res = f"res-{a}-{p}-{r}"
                attrs = {"internet_exposed": r == 1, "toxic_exposed_vulnerable": r == 2, "account_id": acct}
                _add(graph, res, EntityType.CLOUD_RESOURCE, severity=SEVERITIES[index % 5], attributes=attrs)
                _link(graph, app, res, RelationshipType.CONTAINS)
                pkg = f"pkg-{a}-{p}-{r}"
                _add(graph, pkg, EntityType.PACKAGE, label=f"lib{index % 3}@1.0", attributes={"ecosystem": "pypi", "version": "1.0"})
                _link(graph, res, pkg, RelationshipType.CONTAINS)
                vuln = f"vuln-{a}-{p}-{r}"
                cve = f"CVE-2026-{index % 4:04d}"
                _add(
                    graph,
                    vuln,
                    EntityType.VULNERABILITY,
                    label=cve,
                    severity=SEVERITIES[(index + 1) % 4],
                    attributes={"vulnerability_id": cve, "finding_ids_by_asset": {pkg: [f"f-{index}", f"g-{index}"]}},
                )
                _link(graph, pkg, vuln, RelationshipType.VULNERABLE_TO)
                _link(graph, res, vuln, RelationshipType.CONTAINS)
                misconfig = f"mis-{a}-{p}-{r}"
                _add(graph, misconfig, EntityType.MISCONFIGURATION, severity="medium", attributes={"finding_id": f"m-{index}"})
                _link(graph, res, misconfig, RelationshipType.CONTAINS)
            if p:
                _link(graph, f"res-{a}-{p - 1}-0", f"res-{a}-{p}-0", RelationshipType.USES)
                _link(graph, f"res-{a}-{p}-1", f"res-{a}-{p - 1}-1", RelationshipType.LATERAL_PATH)
        if a:
            _link(graph, f"app-{a - 1}-0", f"app-{a}-0", RelationshipType.USES)
    return graph


def _store(tmp_path, graph: UnifiedGraph, name: str = "graph.db") -> SQLiteGraphStore:
    store = SQLiteGraphStore(db_path=tmp_path / name)
    store.save_graph(graph)
    return store


def _reference(store: SQLiteGraphStore, tenant: str = TENANT) -> UnifiedGraph:
    return store.load_graph(tenant_id=tenant, scan_id=SCAN, relationship_types=ROLLUP_RELATIONSHIPS)


PAGES = [(0, None), (0, 2), (1, 2), (2, 100), (50, 10)]


def test_every_stored_scope_and_page_equals_drill_down_over_the_full_snapshot(tmp_path):
    graph = generate_drill_estate()
    store = _store(tmp_path, graph)
    full = _reference(store)
    scopes = materialize_drill_scopes(graph)
    assert {scope.parent_id for scope in scopes} >= {"org-0", "acct-0", "acct-1", "acct-2"}, "fixture must exercise nested scopes"
    for scope in scopes:
        for offset, limit in PAGES:
            stored = store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id=scope.parent_id, offset=offset, limit=limit)
            assert stored == drill_down(full, scope.parent_id, offset=offset, limit=limit), (scope.parent_id, offset, limit)


def test_every_stored_child_aggregate_equals_scope_index(tmp_path):
    graph = generate_drill_estate(accounts=4, apps=2, resources=3)
    full = _reference(_store(tmp_path, graph))
    index = ScopeIndex(full)
    checked = 0
    for scope in materialize_drill_scopes(graph):
        for child in scope.children:
            assert child.aggregate == index.aggregate(child.child_id).to_dict(), child.child_id
            checked += 1
    assert checked >= 10


def test_benchmark_estate_scopes_match_or_keep_the_load_path(tmp_path):
    """The agent estate generator shares servers and packages; any scope it stores must still be exact."""
    from agent_bom.graph.builder import build_unified_graph_from_report
    from scripts.generate_graph_benchmark_estate import generate_estate

    report, _summary = generate_estate(agents=40, seed=7, vulnerable_package_rate=0.3)
    graph = build_unified_graph_from_report(report, scan_id=SCAN, tenant_id=TENANT)
    store = _store(tmp_path, graph)
    full = _reference(store)
    stored_ids = {scope.parent_id for scope in materialize_drill_scopes(graph)}
    children = ScopeIndex(full).children
    big = [nid for nid in children if len(ScopeIndex(full).descendants(nid)) > BUDGET]
    assert big, "fixture must contain scopes above the budget"
    for node_id in big:
        stored = store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id=node_id, limit=20)
        if node_id in stored_ids:
            assert stored == drill_down(full, node_id, limit=20), node_id
        else:
            assert stored is None, node_id


def test_a_scope_whose_children_overlap_reconciles_each_page_exactly(tmp_path):
    """Shared descendants change a page's reconciliation and first-owner edges; every page must still match."""
    graph = generate_drill_estate()
    # res-0-1-0 (and its findings) now also sit under app-0-0, and app-0-2 shares a package with app-0-1.
    _link(graph, "app-0-0", "res-0-1-0", RelationshipType.CONTAINS)
    _link(graph, "app-0-2", "pkg-0-1-1", RelationshipType.CONTAINS)
    _link(graph, "res-0-2-3", "res-0-1-0", RelationshipType.USES)
    store = _store(tmp_path, graph)
    full = _reference(store)
    stored = {scope.parent_id: scope for scope in materialize_drill_scopes(graph)}
    assert stored["acct-0"].overlap and not stored["acct-1"].overlap
    for parent in ("acct-0", "org-0"):
        for offset, limit in [*PAGES, (1, 1), (2, 1)]:
            answer = store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id=parent, offset=offset, limit=limit)
            assert answer == drill_down(full, parent, offset=offset, limit=limit), (parent, offset, limit)
    whole = drill_down(full, "acct-0")
    assert whole["aggregate_count_metadata"]["shared_descendants"] > 0, "fixture must overlap"
    # Siblings never contain one another (a parent above a sibling is dropped), so none excludes another.
    index = ScopeIndex(full)
    expected = [(nid, index.aggregate(nid).to_dict(), index.disclosure(nid)) for nid in ("app-0-0", "app-0-2", "app-0-1")]
    rows = store.stored_node_aggregates(tenant_id=TENANT, scan_id=SCAN, node_ids=["app-0-0", "app-0-2", "app-0-1"])
    assert [(row["node_id"], row["aggregate"], row["finding_disclosure"]) for row in rows] == expected
    assert whole["edges"], "fixture must draw a relationship between overlapping children"


def test_small_scopes_and_unknown_nodes_are_not_stored(tmp_path):
    store = _store(tmp_path, generate_drill_estate())
    assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="res-0-0-0") is None
    assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="missing") is None


class TestSuppression:
    def test_a_suppression_under_the_scope_takes_the_load_path(self, tmp_path):
        store = _store(tmp_path, generate_drill_estate())
        assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="acct-0", suppressed_finding_ids=frozenset({"f-0"})) is None
        assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="acct-0", suppressed_finding_ids=frozenset({"m-1"})) is None
        assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="org-0", suppressed_finding_ids=frozenset({"f-0"})) is None

    def test_a_suppression_elsewhere_keeps_the_stored_answer_exact(self, tmp_path):
        store = _store(tmp_path, generate_drill_estate())
        suppressed = frozenset({"f-0", "m-0"})  # both under acct-0, not acct-1
        stored = store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="acct-1", suppressed_finding_ids=suppressed)
        assert stored is not None
        assert stored == drill_down(_reference(store), "acct-1", suppressed_finding_ids=suppressed)

    def test_the_suppression_changes_the_answer_it_guards(self, tmp_path):
        """Non-vacuous: the stored (unsuppressed) counts would be wrong under this suppression."""
        store = _store(tmp_path, generate_drill_estate())
        full = _reference(store)
        suppressed = frozenset({"m-0", "f-0", "g-0"})
        assert drill_down(full, "acct-0", suppressed_finding_ids=suppressed) != drill_down(full, "acct-0")


class TestSnapshotLifecycle:
    def test_tenants_never_read_each_others_scopes(self, tmp_path):
        store = SQLiteGraphStore(db_path=tmp_path / "graph.db")
        store.save_graph(generate_drill_estate(tenant="tenant-a"))
        store.save_graph(generate_drill_estate(tenant="tenant-b", accounts=2, apps=4, resources=2))
        for tenant in ("tenant-a", "tenant-b"):
            stored = store.stored_drill_down(tenant_id=tenant, scan_id=SCAN, node_id="org-0", limit=None)
            assert stored == drill_down(_reference(store, tenant), "org-0"), tenant
        assert store.stored_drill_down(tenant_id="tenant-c", scan_id=SCAN, node_id="org-0") is None

    def test_rewriting_a_scan_replaces_its_scopes(self, tmp_path):
        store = _store(tmp_path, generate_drill_estate())
        store.save_graph(generate_drill_estate(accounts=2))
        stored = store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="org-0")
        assert stored is not None and stored["summary"]["direct_child_count"] == 2
        assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="acct-2") is None

    def test_a_snapshot_written_without_scopes_keeps_the_load_path(self, tmp_path):
        graph = generate_drill_estate()
        store = SQLiteGraphStore(db_path=tmp_path / "graph.db")
        store.save_graph_streaming(scan_id=SCAN, tenant_id=TENANT, nodes=iter(list(graph.nodes.values())), edges=iter(list(graph.edges)))
        assert store.stored_drill_down(tenant_id=TENANT, scan_id=SCAN, node_id="org-0") is None

    def test_deleting_a_snapshot_deletes_its_scopes(self, tmp_path):
        store = _store(tmp_path, generate_drill_estate())
        store.delete_snapshot(tenant_id=TENANT, scan_id=SCAN)
        import sqlite3

        with sqlite3.connect(tmp_path / "graph.db") as conn:
            for table in DRILL_SCOPE_TABLES:
                assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table  # nosec B608 - static


class TestRollupEndpoint:
    @pytest.fixture
    def client_store(self, tmp_path):
        from starlette.testclient import TestClient

        from agent_bom.api import graph_rollup_cache
        from agent_bom.api import stores as api_stores
        from agent_bom.api.server import app
        from agent_bom.api.stores import set_graph_store

        store = _store(tmp_path, generate_drill_estate(tenant="default"))
        original = api_stores._graph_store
        set_graph_store(store)
        graph_rollup_cache._CACHE.clear()
        try:
            yield TestClient(app), store
        finally:
            set_graph_store(original)
            graph_rollup_cache._CACHE.clear()

    def _spy_loads(self, store, monkeypatch) -> list[str]:
        seen: list[str] = []
        for name in ("load_graph", "load_rollup_graph", "traverse_subgraph"):
            original = getattr(type(store), name)

            def _spy(self, *args, _name=name, _original=original, **kwargs):
                seen.append(_name)
                return _original(self, *args, **kwargs)

            monkeypatch.setattr(type(store), name, _spy)
        return seen

    def test_a_large_scope_drill_reads_stored_rows_and_answers_the_full_load_answer(self, client_store, monkeypatch):
        client, store = client_store
        expected = drill_down(_reference(store, "default"), "org-0", limit=200)
        calls = self._spy_loads(store, monkeypatch)
        response = client.get("/v1/graph/rollup", params={"scan_id": SCAN, "node": "org-0"})
        assert response.status_code == 200, response.text
        assert calls == [], calls
        generation = store.snapshot_identity(tenant_id="default", scan_id=SCAN, for_paging=True)[1]
        assert response.json() == expected | {"snapshot_generation": generation}

    def test_a_filtered_drill_keeps_the_load_path(self, client_store, monkeypatch):
        client, store = client_store
        expected = drill_down(_reference(store, "default"), "org-0", limit=200, filters=_filters(exposed_only=True))
        calls = self._spy_loads(store, monkeypatch)
        response = client.get("/v1/graph/rollup", params={"scan_id": SCAN, "node": "org-0", "exposed": "true"})
        assert response.status_code == 200, response.text
        assert "load_graph" in calls
        assert {k: v for k, v in response.json().items() if k != "snapshot_generation"} == expected


def _filters(**kwargs):
    from agent_bom.graph.rollup import RollupFilters

    return RollupFilters(**kwargs)


class TestNodeAggregates:
    def test_every_stored_child_disclosure_equals_scope_index(self, tmp_path):
        graph = generate_drill_estate()
        index = ScopeIndex(_reference(_store(tmp_path, graph)))
        children = [child for scope in materialize_drill_scopes(graph) for child in scope.children]
        assert any(child.disclosure["sole_finding"] for child in children), "fixture must exercise a sole finding"
        for child in children:
            assert child.disclosure == index.disclosure(child.child_id), child.child_id

    @pytest.fixture
    def client_store(self, tmp_path):
        from starlette.testclient import TestClient

        from agent_bom.api import stores as api_stores
        from agent_bom.api.server import app
        from agent_bom.api.stores import set_graph_store

        store = _store(tmp_path, generate_drill_estate(tenant="default"))
        original = api_stores._graph_store
        set_graph_store(store)
        try:
            yield TestClient(app), store
        finally:
            set_graph_store(original)

    def _get(self, client, ids):
        response = client.get("/v1/graph/node-aggregates", params={"scan_id": SCAN, "node_id": ids})
        assert response.status_code == 200, response.text
        return response.json()

    def _load_path(self, client, store, monkeypatch, ids):
        with monkeypatch.context() as patch:
            patch.setattr(type(store), "stored_node_aggregates", lambda self, **kwargs: None)
            return self._get(client, ids)

    @pytest.mark.parametrize("ids", [["acct-0"], ["acct-2", "acct-0", "acct-1"], ["app-1-2", "app-1-0"], ["owned-0"]])
    def test_stored_siblings_answer_without_a_load_and_match_the_load_path(self, client_store, monkeypatch, ids):
        client, store = client_store
        expected = self._load_path(client, store, monkeypatch, ids)
        calls = TestRollupEndpoint._spy_loads(None, store, monkeypatch)
        assert self._get(client, ids) == expected
        assert calls == [], calls

    @pytest.mark.parametrize("ids", [["org-0", "acct-0"], ["acct-0", "app-1-0"], ["org-0"], ["acct-0", "missing"]])
    def test_anything_but_stored_siblings_keeps_the_load_path(self, client_store, monkeypatch, ids):
        client, store = client_store
        assert store.stored_node_aggregates(tenant_id="default", scan_id=SCAN, node_ids=ids) is None
        assert self._get(client, ids) == self._load_path(client, store, monkeypatch, ids)

    def test_a_suppression_under_a_requested_node_keeps_the_load_path(self, client_store):
        _client, store = client_store
        suppressed = frozenset({"f-0"})  # under acct-0 only
        kwargs = {"tenant_id": "default", "scan_id": SCAN, "suppressed_finding_ids": suppressed}
        assert store.stored_node_aggregates(**kwargs, node_ids=["acct-0"]) is None
        assert store.stored_node_aggregates(**kwargs, node_ids=["acct-1", "acct-0"]) is None
        rows = store.stored_node_aggregates(**kwargs, node_ids=["acct-1"])
        index = ScopeIndex(_reference(store, "default"), suppressed)
        assert rows[0]["aggregate"] == index.aggregate("acct-1").to_dict()
        assert rows[0]["finding_disclosure"] == index.disclosure("acct-1")


def test_pre_fleet_rollups_fall_back_to_snapshot_in_all_read_paths(tmp_path):
    import sqlite3

    graph = generate_drill_estate()
    graph.add_node(UnifiedNode(id="endpoint", label="Workstation", entity_type=EntityType.FLEET))
    store = _store(tmp_path, graph)
    scope = {"tenant_id": TENANT, "scan_id": SCAN}
    assert store.stored_node_aggregates(**scope, node_ids=["acct-0"]) is not None
    with sqlite3.connect(tmp_path / "graph.db") as conn:
        conn.execute(
            "UPDATE graph_drill_scopes SET extra = json_remove(extra, '$.rollup_revision') WHERE tenant_id=? AND scan_id=?", (TENANT, SCAN)
        )
    assert store.stored_top_level(**scope) is None
    assert store.stored_drill_down(**scope, node_id="org-0") is None
    assert store.stored_node_aggregates(**scope, node_ids=["acct-0"]) is None
    assert store.stored_scope_findings(**scope, node_id="org-0") is None
    assert drill_down(_reference(store), "org-0")["children"]
