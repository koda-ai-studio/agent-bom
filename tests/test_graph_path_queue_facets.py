"""Filtered attack-path queue reads from stored facets equal today's read-time ranking, on three estate shapes."""

from __future__ import annotations

import sqlite3

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from tests.graph_path_facet_parity import assert_queue_parity, mark_kev

pytestmark = pytest.mark.graph_contract("warn")


def _demo():
    from agent_bom.demo_estate.showcase_graph import build_showcase_graph

    graph, _, _ = build_showcase_graph(profile="current")
    return graph


def _generated():
    from agent_bom.graph.builder import build_unified_graph_from_report
    from scripts.generate_graph_benchmark_estate import generate_estate

    report, _ = generate_estate(agents=30, seed=11, vulnerable_package_rate=0.4)
    graph = build_unified_graph_from_report(report, scan_id="gen", tenant_id="facets")
    mark_kev(graph)
    return graph


def _connected():
    from scripts.connected_scale_estate import build_connected_estate

    graph, _ = build_connected_estate(2000, tenant_id="facets", scan_id="conn")
    graph.created_at = "2026-11-29T00:00:00+00:00"
    mark_kev(graph, every=4)
    return graph


@pytest.mark.parametrize("build", [_demo, _generated, _connected], ids=["demo", "generated", "connected"])
@pytest.mark.parametrize("cap", [7, 200_000])
def test_stored_facets_answer_every_filter_and_kev_slice_like_the_live_ranking(tmp_path, build, cap):
    graph = build()
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(graph)
    kev_seen = assert_queue_parity(store, tenant=graph.tenant_id, scan=graph.scan_id, cap=cap)
    assert kev_seen > 0, "fixture must contain known-exploited paths"


def test_a_snapshot_without_stored_facets_keeps_the_live_reads(tmp_path):
    graph = _generated()
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(graph)
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE graph_snapshots SET path_facet_counts = NULL")
    assert store.snapshot_kev_page(tenant_id="facets", scan_id="gen", kev=True, cap=10) is None
    page = store.snapshot_queue_page(tenant_id="facets", scan_id="gen", limit=5, min_severity="high")
    assert page is not None and page.total > 0


def test_the_kev_route_answers_the_same_from_stored_facets_and_from_the_whole_queue(tmp_path, monkeypatch):
    from starlette.testclient import TestClient

    from agent_bom.api import graph_store_support
    from agent_bom.api import stores as api_stores
    from agent_bom.api.routes.graph_routes import kev_queue
    from agent_bom.api.server import app
    from agent_bom.api.stores import set_graph_store
    from agent_bom.mcp_tools import exposure_queue

    graph = _generated()
    graph.tenant_id = "default"
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(graph)
    original = api_stores._graph_store
    set_graph_store(store)
    client = TestClient(app)

    def answers(params):
        graph_store_support._STATS_CACHE.clear()
        response = client.get("/v1/graph/attack-paths", params={"scan_id": "gen", **params})
        assert response.status_code == 200, response.text
        return response.json()

    try:
        for cap in (5, 200_000):
            monkeypatch.setattr(kev_queue, "SEARCH_PATH_CAP", cap)
            monkeypatch.setattr(exposure_queue, "SEARCH_PATH_CAP", cap)
            cases = [
                {"kev": kev, "limit": 4, **extra}
                for kev in ("true", "false")
                for extra in ({}, {"min_severity": "high"}, {"has_credential": "true"})
            ]
            stored = [answers(case) for case in cases]
            with sqlite3.connect(db) as conn:
                saved = conn.execute("SELECT path_facet_counts FROM graph_snapshots").fetchone()[0]
                conn.execute("UPDATE graph_snapshots SET path_facet_counts = NULL")
            try:
                assert [answers(case) for case in cases] == stored
            finally:
                with sqlite3.connect(db) as conn:
                    conn.execute("UPDATE graph_snapshots SET path_facet_counts = ?", (saved,))
        assert any(page["pagination"]["total"] for page in stored)
    finally:
        set_graph_store(original)
