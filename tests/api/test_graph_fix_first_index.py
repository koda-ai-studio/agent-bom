"""The fix-first view reads the snapshot's fix-first index, not the whole snapshot, with the same answer.

Rank, presentation grouping and crown-jewel targets are fixed per stored path
when the snapshot is written. An unfocused request reads only counts, the top
presentation groups, the remediation head and crown-jewel paths, then builds
cards from those paths' hop nodes and their edges. Every response here is
compared with today's computation over the fully loaded, runtime-enriched
snapshot.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

import pytest
from starlette.testclient import TestClient

from agent_bom.api import stores as api_stores
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.routes.graph_routes import views
from agent_bom.api.routes.graph_routes.payloads import _fix_first_graph_view_payload
from agent_bom.api.server import app
from agent_bom.api.store import InMemoryJobStore
from agent_bom.api.stores import set_graph_store
from agent_bom.cloud.runtime_graph_evidence import _enrich_loaded_graph_runtime_evidence
from agent_bom.demo_estate.enterprise_composition import build_demo_estate
from agent_bom.demo_estate.enterprise_correlation import build_estate_correlations
from agent_bom.demo_estate.enterprise_findings import build_estate_findings
from agent_bom.demo_estate.estate_graph import project_estate_into_graph
from agent_bom.graph.builder import build_unified_graph_from_report
from agent_bom.graph.container import UnifiedGraph
from scripts.connected_scale_estate import build_connected_estate
from tests.graph.test_snapshot_paths import shared_server_estate

SCAN = "fix-first-scan"


def _demo_graph() -> UnifiedGraph:
    estate = build_demo_estate(tenant_id="default")
    graph = UnifiedGraph(scan_id=SCAN, tenant_id="default")
    project_estate_into_graph(graph, estate, findings=build_estate_findings(estate), correlations=build_estate_correlations(estate))
    return graph


def _report_graph(tenant: str = "default") -> UnifiedGraph:
    return build_unified_graph_from_report(shared_server_estate(agents=40, group_size=10), scan_id=SCAN, tenant_id=tenant)


def _connected_graph() -> UnifiedGraph:
    graph, _marks = build_connected_estate(3_000, scan_id=SCAN, tenant_id="default")
    return graph


_ESTATES = {"demo": _demo_graph, "report": _report_graph, "connected": _connected_graph}


@pytest.fixture(scope="module", params=sorted(_ESTATES))
def saved_store(request, tmp_path_factory):
    path = tmp_path_factory.mktemp(request.param) / "graph.db"
    store = SQLiteGraphStore(path)
    store.save_graph(_ESTATES[request.param]())
    # Another tenant's snapshot under the same scan id must never leak in.
    store.save_graph(_report_graph("other-tenant"))
    return request.param, path, store


@pytest.fixture()
def served(saved_store, monkeypatch):
    name, path, store = saved_store
    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(path))
    monkeypatch.setattr(views, "read_cache_get", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(views, "read_cache_put", lambda *_args, **_kwargs: None)
    original = api_stores._graph_store
    # Reads go through the current-estate view built from the job store; isolate it from other tests' jobs.
    monkeypatch.setattr(api_stores, "_store", InMemoryJobStore())
    set_graph_store(store)
    try:
        yield name, path, store
    finally:
        set_graph_store(original)


def _reference(store: SQLiteGraphStore, **params: Any) -> dict[str, Any]:
    graph = _enrich_loaded_graph_runtime_evidence(store.load_graph(scan_id=SCAN, tenant_id="default"), "default")
    payload = _fix_first_graph_view_payload(graph, graph_store=store, **params)
    return json.loads(json.dumps(payload, default=str))


def _served(**params: Any) -> dict[str, Any]:
    response = TestClient(app).get("/v1/graph/views/fix-first", params={"scan_id": SCAN, **params})
    assert response.status_code == 200, response.text
    body = response.json()
    body.pop("snapshot_generation")
    return body


def _no_full_load(store: SQLiteGraphStore, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("an unfocused fix-first read must not load the whole snapshot")

    monkeypatch.setattr(store, "load_graph", refuse)
    edges = store.edges_for_node_ids

    def card_edges_only(*args: Any, **kwargs: Any) -> Any:
        # Remediation priorities come from bindings recorded at persist, not from hydrating the ranked head.
        assert not kwargs.get("relationships"), "remediation must not re-read finding edges of the ranked head"
        return edges(*args, **kwargs)

    monkeypatch.setattr(store, "edges_for_node_ids", card_edges_only)


@pytest.mark.parametrize("limit", [1, 3, 8, 25])
def test_unfocused_view_reads_the_index_with_the_full_load_answer(served, monkeypatch, limit):
    _name, _path, store = served
    expected = _reference(store, cve="", package="", agent="", limit=limit)
    assert expected["cards"], "fixture must produce ranked paths"
    with monkeypatch.context() as patched:
        _no_full_load(store, patched)
        actual = _served(limit=limit)
    assert actual == expected


def test_focused_view_keeps_the_full_load_answer(served):
    _name, _path, store = served
    unfocused = _reference(store, cve="", package="", agent="", limit=25)
    card = unfocused["cards"][-1]
    focuses = [
        {"cve": (card["affected"]["finding_labels"] or [""])[0]},
        {"package": (card["affected"]["packages"] or [""])[0]},
        {"agent": (card["affected"]["agents"] or [""])[0]},
        {"cve": "CVE-0000-NOPE"},
    ]
    for focus in focuses:
        params = {"cve": "", "package": "", "agent": "", **focus, "limit": 5}
        assert _served(**params) == _reference(store, **params), focus


def test_snapshot_without_the_index_keeps_the_full_load_answer(served, monkeypatch):
    name, path, store = served
    expected = _reference(store, cve="", package="", agent="", limit=8)
    conn = sqlite3.connect(path)
    try:
        (raw,) = conn.execute("SELECT analysis_status FROM graph_snapshots WHERE tenant_id = 'default' AND scan_id = ?", (SCAN,)).fetchone()
        status = json.loads(raw)
        observed = status["paths"]["observed"]
        stripped = {key: value for key, value in observed.items() if key in {"version", "count"}}
        status["paths"]["observed"] = stripped
        conn.execute(
            "UPDATE graph_snapshots SET analysis_status = ? WHERE tenant_id = 'default' AND scan_id = ?", (json.dumps(status), SCAN)
        )
        conn.commit()
        assert _served(limit=8) == expected
    finally:
        status["paths"]["observed"] = observed
        conn.execute(
            "UPDATE graph_snapshots SET analysis_status = ? WHERE tenant_id = 'default' AND scan_id = ?", (json.dumps(status), SCAN)
        )
        conn.commit()
        conn.close()


def test_unreached_crown_jewels_fall_back_to_the_whole_snapshot(tmp_path, monkeypatch):
    from agent_bom.api.fix_first_index_view import fix_first_index_payload
    from agent_bom.graph.node import UnifiedNode
    from agent_bom.graph.types import EntityType

    graph = _report_graph()
    graph.add_node(
        UnifiedNode(id="data:unreached", entity_type=EntityType.DATA_STORE, label="unreached", attributes={"data_sensitivity": "pii"})
    )
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(graph)
    assert fix_first_index_payload(store, tenant_id="default", scan_id=SCAN, limit=8, enrich=_enrich_loaded_graph_runtime_evidence) is None

    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(tmp_path / "graph.db"))
    monkeypatch.setattr(views, "read_cache_get", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(views, "read_cache_put", lambda *_args, **_kwargs: None)
    original = api_stores._graph_store
    set_graph_store(store)
    try:
        assert _served(limit=8) == _reference(store, cve="", package="", agent="", limit=8)
    finally:
        set_graph_store(original)


def test_crown_jewel_path_reads_are_capped_and_reported(tmp_path, monkeypatch):
    from agent_bom.api import fix_first_index_view
    from agent_bom.api.fix_first_index_view import fix_first_index_payload

    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_demo_graph())
    expected = _reference(store, cve="", package="", agent="", limit=8)
    jewel_paths = expected["campaign_completeness"]["total"]
    assert jewel_paths > 3 and expected["campaign_completeness"]["complete"] is True
    assert expected["campaign_completeness"]["returned"] == jewel_paths

    monkeypatch.setattr(fix_first_index_view, "CROWN_JEWEL_PATH_BUDGET", 3)
    capped = fix_first_index_payload(store, tenant_id="default", scan_id=SCAN, limit=8, enrich=_enrich_loaded_graph_runtime_evidence)
    assert capped is not None
    assert capped["campaign_completeness"] == {
        "status": "truncated",
        "complete": False,
        "sampled": False,
        "truncated": True,
        "returned": 3,
        "total": jewel_paths,
        "reason": "crown_jewel_path_budget",
    }
    assert capped["summary"]["campaign_count"] <= 3
    unaffected = ("cards", "remediation_priorities", "completeness", "focus")
    assert {key: capped[key] for key in unaffected} == {key: expected[key] for key in unaffected}


def test_remediation_bindings_are_read_from_a_covering_index(tmp_path):
    """The binding column sits after path_json; reading it from the table walks path_json's overflow pages."""
    path = tmp_path / "graph.db"
    SQLiteGraphStore(path).save_graph(_report_graph())
    conn = sqlite3.connect(path)
    try:
        plan = " ".join(
            str(row[3])
            for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT remediation_binding FROM graph_attack_paths "
                "WHERE tenant_id = ? AND scan_id = ? AND fix_first_rank < ? ORDER BY fix_first_rank",
                ("default", SCAN, 5000),
            )
        )
    finally:
        conn.close()
    assert "COVERING INDEX idx_gap_fix_first_binding" in plan, plan


def test_card_neighbours_are_probed_by_key_not_hydrated(tmp_path, monkeypatch):
    from agent_bom.api.fix_first_index_view import fix_first_index_payload

    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(_connected_graph())
    hydrated: set[str] = set()
    probed: set[str] = set()
    nodes_by_ids, existing = store.nodes_by_ids, store.existing_node_ids

    def record_rows(**kwargs: Any) -> Any:
        hydrated.update(kwargs["node_ids"])
        return nodes_by_ids(**kwargs)

    def record_keys(**kwargs: Any) -> Any:
        probed.update(kwargs["node_ids"])
        return existing(**kwargs)

    monkeypatch.setattr(store, "nodes_by_ids", record_rows)
    monkeypatch.setattr(store, "existing_node_ids", record_keys)
    payload = fix_first_index_payload(store, tenant_id="default", scan_id=SCAN, limit=8, enrich=_enrich_loaded_graph_runtime_evidence)
    assert payload is not None
    hops = {hop for card in payload["cards"] for hop in card["attack_path"]["hops"]}
    assert probed and not probed & hydrated
    assert hops <= hydrated


class _RecordingConnection:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.statements: list[tuple[str, Any]] = []

    def execute(self, sql: str, params: Any = ()) -> Any:
        self.statements.append((sql, params))
        return self.conn.execute(sql, params)


@pytest.mark.parametrize("estate", sorted(_ESTATES))
def test_index_reads_are_ranges_not_walks_of_every_stored_path(tmp_path, estate):
    """Each path read is bounded by its own key: a walk of every stored path probes every table row (seconds cold at 10^6)."""
    from agent_bom.db.graph_stored_path_reads import stored_fix_first_index

    path = tmp_path / "graph.db"
    SQLiteGraphStore(path).save_graph(_ESTATES[estate]())
    conn = _RecordingConnection(sqlite3.connect(path))
    try:
        found = stored_fix_first_index(conn, tenant_id="default", scan_id=SCAN, groups=10, head=50, jewel_limit=20_000, ph="?")
        assert found is not None and found.group_paths
        walks = []
        for sql, params in conn.statements:
            if "graph_attack_paths" not in sql:
                continue
            for row in conn.conn.execute("EXPLAIN QUERY PLAN " + sql, params):
                detail = str(row[3])
                # The crown-jewel index is partial: its whole range holds only crown-jewel paths.
                if "graph_attack_paths" in detail and "idx_gap_crown_jewel" not in detail and "scan_id=?)" in detail:
                    walks.append(f"{sql} -> {detail}")
    finally:
        conn.conn.close()
    assert not walks, walks
