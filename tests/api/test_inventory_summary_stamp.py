"""The unfiltered inventory summary is served from counts stamped after the snapshot commits.

The stamp records the inventory query's facets, total and finding count with
the snapshot revision it read; it answers only while the snapshot still has
that revision, and the response must equal the live query's.
"""

from __future__ import annotations

import json
import sqlite3

import pytest
from starlette.testclient import TestClient

from agent_bom.api import stores as api_stores
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.server import app
from agent_bom.api.store import InMemoryJobStore
from agent_bom.api.stores import set_graph_store
from tests.test_graph_drill_scopes import SCAN, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")


@pytest.fixture
def served(tmp_path, monkeypatch):
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(generate_drill_estate(tenant="default"))
    # Reads go through the current-estate view built from the job store; a job another test left behind
    # would point them at a projection instead of this snapshot.
    monkeypatch.setattr(api_stores, "_store", InMemoryJobStore())
    original = api_stores._graph_store
    set_graph_store(store)
    try:
        yield store, db, TestClient(app)
    finally:
        set_graph_store(original)


def _summary(client, **params):
    response = client.get("/v1/inventory/summary", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _live(client, db, **params):
    with sqlite3.connect(db) as conn:
        saved = conn.execute("SELECT inventory_summary FROM graph_snapshots WHERE scan_id = ?", (SCAN,)).fetchone()[0]
        conn.execute("UPDATE graph_snapshots SET inventory_summary = NULL WHERE scan_id = ?", (SCAN,))
    try:
        return _summary(client, **params)
    finally:
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE graph_snapshots SET inventory_summary = ? WHERE scan_id = ?", (saved, SCAN))


def _traced(store, monkeypatch) -> list[str]:
    statements: list[str] = []
    original = store._open_ro_conn

    def traced():
        conn = original()
        if conn is not None:
            conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, "_open_ro_conn", traced)
    return statements


def test_the_stamp_answers_the_unfiltered_summary_exactly(served, monkeypatch):
    store, db, client = served
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT inventory_summary FROM graph_snapshots").fetchone()[0]
    live = _live(client, db)
    statements = _traced(store, monkeypatch)
    stamped = _summary(client)
    assert json.dumps(stamped) == json.dumps(live)
    assert stamped["total_assets"] > 0 and stamped["by_type"]
    assert not any("finding_links" in statement for statement in statements)


@pytest.mark.parametrize("params", [{"type": "cloud_resource"}, {"environment": "prod"}, {"min_severity": "high"}])
def test_a_filtered_summary_keeps_the_live_query(served, monkeypatch, params):
    store, db, client = served
    statements = _traced(store, monkeypatch)
    assert _summary(client, **params) == _live(client, db, **params)
    assert any("finding_links" in statement for statement in statements)


def test_a_rewrite_records_the_counts_of_the_rows_it_wrote(served, monkeypatch):
    store, db, client = served
    before = _summary(client)
    store.save_graph(generate_drill_estate(tenant="default", accounts=1))
    statements = _traced(store, monkeypatch)
    after = _summary(client)
    assert not any("finding_links" in statement for statement in statements)
    assert after == _live(client, db)
    assert after["total_assets"] < before["total_assets"]


def test_a_failed_stamp_never_fails_the_save(tmp_path, monkeypatch):
    store = SQLiteGraphStore(tmp_path / "graph.db")

    def broken(*_args, **_kwargs):
        raise RuntimeError("stamp query failed")

    monkeypatch.setattr(store, "_query_inventory_on", broken)
    store.save_graph(generate_drill_estate(tenant="default"))
    assert store.stored_inventory_summary(tenant_id="default", scan_id=SCAN) is None
    assert store.snapshot_stats(tenant_id="default", scan_id=SCAN)["total_nodes"] > 0


def test_each_tenant_reads_its_own_stamp(tmp_path):
    db = tmp_path / "graph.db"
    store = SQLiteGraphStore(db)
    store.save_graph(generate_drill_estate(tenant="tenant-a", accounts=3))
    store.save_graph(generate_drill_estate(tenant="tenant-b", accounts=1))
    a = store.stored_inventory_summary(tenant_id="tenant-a", scan_id=SCAN)
    b = store.stored_inventory_summary(tenant_id="tenant-b", scan_id=SCAN)
    assert a is not None and b is not None and a["total"] > b["total"] > 0
