"""A repeated configuration can share decoding work, never authority across revisions."""

import pytest

from agent_bom.api.current_graph_materialize import materialize_projection
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph import UnifiedEdge, UnifiedGraph, UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType


def _seed(store, tenant, rows):
    revisions = []
    for n, (when, value, binding) in enumerate(rows):
        stamp = f"2026-01-0{when}T00:00:00Z"
        source = UnifiedGraph(tenant_id=tenant, scan_id=f"scan-{n}", created_at=stamp)
        for label in ("alice", "bob"):
            source.add_node(
                UnifiedNode(
                    id=label,
                    label=label,
                    entity_type=EntityType.USER if label == "alice" else EntityType.CLOUD_RESOURCE,
                    attributes={"role": [value], "tenant": tenant},
                    data_sources=["inventory"],
                )
            )
        source.add_edge(
            UnifiedEdge(
                source="alice",
                target="bob",
                relationship=RelationshipType.CAN_ACCESS,
                evidence={"authorization_decisions": [{"action": "read", "binding_ids": [binding], "decision": "allow"}]},
            )
        )
        store.save_graph(source)
        revisions.append(store.snapshot_identity(tenant_id=tenant, scan_id=source.scan_id, for_paging=True))
    return tuple(revisions)


def _build(tmp_path, store, tenant, revisions, name):
    path = str(tmp_path / (name + ".db"))
    out = SQLiteGraphStore(path)
    materialize_projection(
        store,
        out,
        path,
        tenant=tenant,
        identity="current-estate:example",
        created_at="2026-02-01T00:00:00Z",
        revisions=revisions,
        manifest_digest="source",
        generation="example",
    )
    return out.load_graph(tenant_id=tenant, scan_id="current-estate:example")


def test_replays_skip_redundant_decoding(tmp_path, monkeypatch):
    store = SQLiteGraphStore(tmp_path / "sources.db")
    revisions = _seed(store, "t", [(1, True, "one"), (2, True, "one"), (3, True, "one")] * 10)
    calls = []
    for cls in (UnifiedNode, UnifiedEdge):
        original = cls.from_stored

        def counted(_method=original, **kw):
            calls.append(_method.__name__)
            return _method(**kw)

        monkeypatch.setattr(cls, "from_stored", staticmethod(counted))
    graph = _build(tmp_path, store, "t", revisions, "view")
    assert len(graph.nodes) == 2 and len(graph.edges) == 1
    assert len(calls) < 38


@pytest.mark.parametrize("budget", [1, 32 * 1024 * 1024])
@pytest.mark.parametrize("tenant", ["alpha", "beta"])
def test_fixed_point_preserves_receipts_and_late_changes(tmp_path, tenant, budget, monkeypatch):
    monkeypatch.setattr("agent_bom.db.graph_projection_rows.ProjectionRows._bytes", budget)
    store = SQLiteGraphStore(tmp_path / "sources.db")
    for t in ("alpha", "beta"):
        rev = _seed(store, t, [(1, True, "one")] * 6 + [(2, 1, "two")] * 5 + [(3, False, "three")] * 6 + [(1, True, "one")])
    revisions = tuple(store.snapshot_identity(tenant_id=tenant, scan_id=i, for_paging=True) for i, _ in rev)

    class PlainStore:
        load_graph = store.load_graph
        snapshot_identity = store.snapshot_identity

    expected = _build(tmp_path, PlainStore(), tenant, revisions, "plain")
    actual = _build(tmp_path, store, tenant, revisions, "optimized")
    assert actual.nodes == expected.nodes
    assert actual.edges == expected.edges
    assert actual.nodes["alice"].attributes["tenant"] == tenant
    assert actual.nodes["alice"].attributes["role"][0] is False
    assert len(actual.edges[0].evidence["authorization_decisions"]) == 3


def test_projection_rejects_rows_from_another_tenant():
    from agent_bom.db.graph_projection_rows import ProjectionRows

    rows = ProjectionRows(UnifiedGraph(tenant_id="a", scan_id="s"))
    for add in (rows.add_node, rows.add_edge):
        with pytest.raises(ValueError, match="tenant mismatch"):
            add({"tenant_id": "b"}, "2026-01-01T00:00:00Z")
    assert not rows.graph.nodes and not rows.graph.edges


def test_legacy_undated_rows_keep_source_time_instead_of_rebuild_time(tmp_path):
    import sqlite3

    path = tmp_path / "sources.db"
    store = SQLiteGraphStore(path)
    _seed(store, "tenant", [(1, True, "one"), (2, True, "two")])
    with sqlite3.connect(path) as db:
        db.execute("UPDATE graph_nodes SET first_seen='', last_seen='' WHERE tenant_id='tenant'")
        db.execute("UPDATE graph_edges SET first_seen='', last_seen='', valid_from='' WHERE tenant_id='tenant'")
    revisions = tuple(store.snapshot_identity(tenant_id="tenant", scan_id=f"scan-{i}", for_paging=True) for i in range(2))
    result = _build(tmp_path, store, "tenant", revisions, "legacy")
    assert result.nodes["alice"].first_seen == "2026-01-01T00:00:00Z"
    assert result.nodes["alice"].last_seen == "2026-01-02T00:00:00Z"
    assert result.edges[0].first_seen == result.edges[0].valid_from == "2026-01-01T00:00:00Z"


def test_rebuild_drops_input_cache_before_indexing(tmp_path, monkeypatch):
    import weakref

    from agent_bom.api import current_graph_materialize as materialize
    from agent_bom.db.graph_projection_rows import ProjectionRows

    store = SQLiteGraphStore(tmp_path / "sources.db")
    revisions = _seed(store, "t", [(1, True, "one")] * 5)
    active = []
    original = materialize.snapshot_index_kwargs

    class TrackingRows(ProjectionRows):
        def __init__(self, graph):
            super().__init__(graph)
            active.append(weakref.ref(self))

    def check_index(target, graph):
        assert len(active) == 1
        rows = active[0]()
        assert rows is None or not rows._stable
        return original(target, graph)

    monkeypatch.setattr(materialize, "ProjectionRows", TrackingRows)
    monkeypatch.setattr(materialize, "snapshot_index_kwargs", check_index)
    graph = _build(tmp_path, store, "t", revisions, "view")
    assert len(graph.nodes) == 2 and len(graph.edges) == 1


def test_changing_clocks_do_not_serialize_attributes_for_noop_check(tmp_path, monkeypatch):
    from agent_bom.db import graph_projection_rows as rows

    store = SQLiteGraphStore(tmp_path / "sources.db")
    revisions = _seed(store, "t", [(1, True, "one"), (2, True, "one"), (3, False, "two")])
    # Every merged node advances its timestamp, so none can be a no-op.
    calls = []
    original = rows.json.dumps

    def track(value, *args, **kwargs):
        if isinstance(value, dict) and "role" in value and not args and not kwargs:
            calls.append(value["role"])
        return original(value, *args, **kwargs)

    monkeypatch.setattr(rows.json, "dumps", track)
    graph = _build(tmp_path, store, "t", revisions, "changing")
    assert graph.nodes["alice"].attributes["role"] == [False]
    assert graph.nodes["alice"].last_seen.startswith("2026-01-03")
    assert not calls


def test_revalidation_reads_all_ordered_revisions_on_one_connection(tmp_path, monkeypatch):
    from agent_bom.api.current_graph_materialize import _revisions

    store = SQLiteGraphStore(tmp_path / "sources.db")
    a = _seed(store, "alpha", [(1, True, "a")] * 4)
    b = _seed(store, "beta", [(1, False, "b")] * 5)
    assert a[0] != b[0]
    expected = (a[2], a[0], ("scan-4", ""), a[1], a[2]) * 70
    opens = []
    read = store._open_ro_conn

    def counted():
        conn = read()
        opens.append(conn)
        return conn

    monkeypatch.setattr(store, "_open_ro_conn", counted)
    assert _revisions(store, "alpha", expected) == expected
    assert len(opens) == 1
    assert _revisions(store, "beta", b) == b
    assert len(opens) == 2
    assert _revisions(store, "alpha", ()) == ()
    assert len(opens) == 2


def test_rebuild_closes_one_shared_source_reader_before_revision_check(tmp_path, monkeypatch):
    import sqlite3

    store = SQLiteGraphStore(tmp_path / "sources.db")
    revisions = _seed(store, "t", [(1, True, "one")] * 12)
    opened = []
    original = store._open_ro_conn

    def tracked(**kwargs):
        if opened:
            with pytest.raises(sqlite3.ProgrammingError):
                opened[-1].execute("SELECT 1")
        opened.append(original(**kwargs))
        return opened[-1]

    monkeypatch.setattr(store, "_open_ro_conn", tracked)
    graph = _build(tmp_path, store, "t", revisions, "shared")
    assert len(graph.nodes) == 2
    assert 1 <= len(opened) <= 2
    with pytest.raises(sqlite3.ProgrammingError):
        opened[-1].execute("SELECT 1")
