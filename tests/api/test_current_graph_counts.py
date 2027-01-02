"""Scalar counts preserve current graph scope without reconstructing its payloads."""

import pytest
from starlette.exceptions import HTTPException

from agent_bom.api.current_graph import CurrentGraphStore
from agent_bom.api.finding_read_context import finding_read_scope
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.store import InMemoryJobStore
from agent_bom.graph import EntityType, UnifiedGraph, UnifiedNode
from tests.api.test_scan_job_sla_history import job

TENANT = "count-tenant"


@pytest.fixture
def estate(tmp_path):
    backing = SQLiteGraphStore(tmp_path / "graph.db")
    jobs = InMemoryJobStore()
    return CurrentGraphStore(backing, jobs), backing, jobs


def record(estate, month, target, nodes, *, partial=False, tenant=TENANT):
    _, backing, jobs = estate
    scan = job(month, tenant=tenant, target=target, findings=[])
    scan.result.update(scan_id=scan.job_id, scan_run={"outcome": "partial" if partial else "complete"})
    graph = UnifiedGraph(scan_id=scan.job_id, tenant_id=tenant, created_at=scan.completed_at)
    for name, kind in nodes:
        graph.add_node(UnifiedNode(id=name, entity_type=kind, label=name))
    backing.save_graph(graph)
    jobs.put(scan)
    return scan.job_id


def test_count_avoids_graph_payloads_and_matches_projection(estate, monkeypatch):
    store, backing, _ = estate
    record(estate, 7, "a", [("shared", EntityType.AGENT), ("conflict", EntityType.PACKAGE)])
    record(estate, 8, "b", [("shared", EntityType.AGENT), ("conflict", EntityType.AGENT), ("new", EntityType.AGENT)])
    record(estate, 9, "c", [("foreign", EntityType.AGENT)], tenant="foreign")
    with monkeypatch.context() as patch:
        patch.setattr(store, "_materialize", lambda *a: pytest.fail("scalar count built graph and paths"))
        patch.setattr(backing, "load_graph", lambda **kw: pytest.fail("scalar count decoded payloads"))
        identity, total = store.count_nodes(tenant_id=TENANT, entity_type="agent")
    graph = store.load_graph(tenant_id=TENANT)
    assert total == 2 == len(graph.nodes_by_type(EntityType.AGENT))
    assert identity == graph.scan_id
    assert store.count_nodes(tenant_id="foreign", entity_type="agent")[1] == 1


def test_partial_and_missing_snapshots_keep_prior_evidence(estate):
    store, backing, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    recent = record(estate, 8, "a", [("partial", EntityType.AGENT)], partial=True)
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 2
    backing.delete_snapshot(tenant_id=TENANT, scan_id=recent)
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 1
    record(estate, 9, "a", [])
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 0


@pytest.mark.parametrize("moves", [1, 100])
def test_count_retries_replaced_source_and_bounds_churn(estate, monkeypatch, moves):
    store, backing, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    original = backing.count_snapshot_nodes
    calls = []

    def changing(**kwargs):
        count = original(**kwargs)
        if len(calls) < moves:
            calls.append(1)
            record(estate, 7, "a", [(f"new-{i}", EntityType.AGENT) for i in range(3)])
        return count

    monkeypatch.setattr(backing, "count_snapshot_nodes", changing)
    if moves == 1:
        assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 3
    else:
        with pytest.raises(HTTPException) as error:
            store.count_nodes(tenant_id=TENANT, entity_type="agent")
        assert error.value.status_code == 503
        assert len(calls) == 3


def test_graph_first_count_keeps_pinned_generation(estate):
    store, _, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    with finding_read_scope():
        graph = store.load_graph(tenant_id=TENANT)
        record(estate, 8, "a", [])
        assert store.count_nodes(tenant_id=TENANT, entity_type="agent") == (graph.scan_id, 1)
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 0


def test_count_first_refuses_to_mix_new_graph_evidence(estate):
    store, _, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    with finding_read_scope():
        identity, count = store.count_nodes(tenant_id=TENANT, entity_type="agent")
        assert count == 1
        record(estate, 8, "a", [])
        with pytest.raises(HTTPException) as error:
            store.load_graph(tenant_id=TENANT)
        assert error.value.status_code == 503
    assert store.load_graph(tenant_id=TENANT).scan_id != identity


def test_posture_uses_scalar_count(estate, monkeypatch):
    from agent_bom.api.routes.compliance_routes import common

    store, _, _ = estate
    record(estate, 7, "a", [("agent", EntityType.AGENT)])
    monkeypatch.setattr(common, "_get_graph_store", lambda: store)
    monkeypatch.setattr(store, "_materialize", lambda *a: pytest.fail("posture rebuilt graph"))
    assert common.estate_agent_count(TENANT)["total"] == 1


def test_warm_count_pins_materialized_generation(estate):
    store, _, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    initial = store.load_graph(tenant_id=TENANT)
    with finding_read_scope():
        assert store.count_nodes(tenant_id=TENANT, entity_type="agent") == (initial.scan_id, 1)
        record(estate, 8, "a", [])
        assert store.load_graph(tenant_id=TENANT).scan_id == initial.scan_id
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 0


def test_count_retries_job_authority_change_during_query(estate, monkeypatch):
    store, backing, _ = estate
    record(estate, 7, "a", [("old", EntityType.AGENT)])
    original = backing.count_snapshot_nodes
    calls = []

    def changing(**kwargs):
        count = original(**kwargs)
        if not calls:
            calls.append(1)
            record(estate, 8, "a", [])
        return count

    monkeypatch.setattr(backing, "count_snapshot_nodes", changing)
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 0


@pytest.mark.parametrize("history_ready", [True, False])
def test_graph_reads_select_compact_jobs_and_preserve_scan_aliases(tmp_path, monkeypatch, history_ready):
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.setenv("AGENT_BOM_SCAN_SNAPSHOTS", "1")
    monkeypatch.delenv("AGENT_BOM_SCAN_SNAPSHOT_READS", raising=False)
    monkeypatch.setenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", "1")
    jobs = SQLiteJobStore(tmp_path / "jobs.db")
    backing = SQLiteGraphStore(tmp_path / "graph.db")
    store = CurrentGraphStore(backing, jobs)
    for month, scope, outcome in [(6, "a", "complete"), (7, "a", "complete"), (8, "a", "partial"), (9, "b", "complete")]:
        scan = job(month, tenant=TENANT, target=scope, findings=[])
        alias = f"snapshot-{month}"
        scan.result.update(scan_id=alias, scan_run={"outcome": outcome, "scan_id": "nested-alias"})
        jobs.put(scan)
        graph = UnifiedGraph(scan_id=alias, tenant_id=TENANT, created_at=scan.completed_at)
        graph.add_node(UnifiedNode(id=alias, entity_type=EntityType.AGENT, label=alias))
        backing.save_graph(graph)
    if history_ready:
        monkeypatch.setattr(jobs, "get", lambda *a, **kw: pytest.fail("full scan report loaded"))
    else:
        with jobs._conn as conn:
            conn.execute("DELETE FROM finding_history_jobs WHERE tenant_id = ?", (TENANT,))
            conn.commit()
    identity, total = store.count_nodes(tenant_id=TENANT, entity_type="agent")
    assert total == 3
    graph = store.load_graph(tenant_id=TENANT)
    assert graph.scan_id == identity
    assert set(graph.nodes) == {"snapshot-7", "snapshot-8", "snapshot-9"}


def test_graph_sources_release_report_payloads_and_ignore_foreign_metadata(monkeypatch):
    from types import SimpleNamespace

    from agent_bom.api.current_graph import graph_scan_id
    from agent_bom.api.current_graph_counts import graph_source_jobs

    monkeypatch.delenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", raising=False)

    def load(key, *, tenant_id):
        assert tenant_id == TENANT
        scan = job(6, tenant=TENANT if key == "own" else "other", target="a", findings=[])
        scan.result.update(scan_id=key, inventory=["payload"])
        return scan

    store = SimpleNamespace(get=load, finding_history_read=lambda *_: pytest.fail("fast reads disabled"))
    sources = graph_source_jobs(store, TENANT, [{"job_id": "own"}, {"job_id": "foreign"}], "v1", None)
    assert [graph_scan_id(item) for item in sources] == ["own"]
    assert sources[0].result == {"retained": True}


@pytest.mark.parametrize("invalid", ["wrong-revision", "foreign", "malformed", "missing-alias", "qualifying"])
def test_graph_sources_reject_unusable_projection(monkeypatch, invalid):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from agent_bom.api.current_graph import graph_scan_id
    from agent_bom.api.current_graph_counts import graph_source_jobs
    from agent_bom.api.storage.finding_history import metadata_for_job

    monkeypatch.setenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", "1")
    monkeypatch.setenv("AGENT_BOM_SCAN_SNAPSHOT_READS", "1" if invalid == "qualifying" else "0")
    scan = job(7, tenant=TENANT, target="a", findings=[])
    scan.result.pop("scan_id", None)
    scan.result.update(scan_run={"scan_id": "nested"})
    projected = metadata_for_job(scan)
    projected.scan_aliases = ["obsolete", "nested"]
    if invalid == "foreign":
        projected.tenant_id = "other"
    if invalid == "missing-alias":
        projected.scan_aliases = []

    def metadata():
        if invalid == "malformed":
            type(projected).model_validate_json("{}")
        return [projected]

    reader = SimpleNamespace(revision=lambda: "v0" if invalid == "wrong-revision" else "v1", jobs=metadata)
    store = SimpleNamespace(get=lambda *_args, **_kw: scan, finding_history_read=lambda _: nullcontext(reader))
    sources = graph_source_jobs(store, TENANT, [{"job_id": scan.job_id}], "v1", None)
    assert [graph_scan_id(item) for item in sources] == [scan.job_id]


def test_graph_history_decodes_only_changed_versions_and_never_shares_tenants(tmp_path, monkeypatch):
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.delenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", raising=False)
    path = str(tmp_path / "history.db")
    jobs = SQLiteJobStore(path)
    writer = SQLiteJobStore(path)
    backing = SQLiteGraphStore(tmp_path / "history-graph.db")
    store = CurrentGraphStore(backing, jobs)
    fixture = store, backing, writer
    first = record(fixture, 6, "a", [("first", EntityType.AGENT)])
    foreign = writer.get(first, tenant_id=TENANT).model_copy(update={"tenant_id": "other"})
    writer.put(foreign)
    graph = UnifiedGraph(scan_id=first, tenant_id="other", created_at=foreign.completed_at)
    graph.add_node(UnifiedNode(id="foreign", entity_type=EntityType.AGENT, label="foreign"))
    backing.save_graph(graph)
    assert set(store.load_graph(tenant_id=TENANT).nodes) == {"first"}
    assert set(store.load_graph(tenant_id="other").nodes) == {"foreign"}
    reads = []
    get = jobs.get

    def counted(job_id, tenant_id):
        reads.append((tenant_id, job_id))
        return get(job_id, tenant_id=tenant_id)

    monkeypatch.setattr(jobs, "get", counted)
    second = record(fixture, 7, "b", [("second", EntityType.AGENT)])
    assert store.count_nodes(tenant_id=TENANT, entity_type="agent")[1] == 2
    assert set(store.load_graph(tenant_id=TENANT).nodes) == {"first", "second"}
    assert reads == [(TENANT, second)]
    changed = writer.get(first, tenant_id=TENANT)
    changed.result["scan_id"] = second
    writer.put(changed)
    assert set(store.load_graph(tenant_id=TENANT).nodes) == {"second"}
    assert reads == [(TENANT, second), (TENANT, first)]
    assert set(store.load_graph(tenant_id="other").nodes) == {"foreign"}


def test_source_metadata_not_cached_under_version_that_changed_during_read(tmp_path, monkeypatch):
    from agent_bom.api.current_graph_counts import graph_source_jobs
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.delenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", raising=False)
    jobs = SQLiteJobStore(str(tmp_path / "jobs.db"))
    store = CurrentGraphStore(SQLiteGraphStore(tmp_path / "g.db"), jobs)
    scan = job(6, tenant=TENANT, target="a", findings=[])
    scan.result.update(scan_id="before")
    jobs.put(scan)
    original = jobs.get

    def replace_after_get(key, tenant_id):
        prior = original(key, tenant_id=tenant_id)
        scan.result.update(scan_id="after")
        jobs.put(scan)
        return prior

    monkeypatch.setattr(jobs, "get", replace_after_get)
    graph_source_jobs(jobs, TENANT, [{"job_id": scan.job_id}], None, None, store._source_metadata)
    assert not store._source_metadata.tokens(TENANT)


def test_background_build_releases_each_decoded_job_between_sources(tmp_path, monkeypatch):
    import weakref
    from types import SimpleNamespace

    from agent_bom.api.current_graph_builds import _build
    from agent_bom.api.current_graph_counts import graph_source_jobs
    from agent_bom.api.finding_read_context import read_once
    from agent_bom.api.store import SQLiteJobStore

    monkeypatch.delenv("AGENT_BOM_SCAN_SNAPSHOT_FAST_READS", raising=False)
    store = SQLiteJobStore(str(tmp_path / "evidence.db"))
    for month in (6, 7, 8):
        store.put(job(month, tenant=TENANT, target=str(month), findings=[]))
    summaries = store.list_summary(tenant_id=TENANT)
    decoded = []
    get = store.get

    def tracked(key, tenant_id):
        assert not any(ref() is not None for ref in decoded)
        scan = get(key, tenant_id=tenant_id)
        decoded.append(weakref.ref(scan))
        return scan

    monkeypatch.setattr(store, "get", tracked)

    def select_sources(tenant):
        sources = graph_source_jobs(store, tenant, summaries, None, None)
        assert len(decoded) == 3
        assert all(ref() is None for ref in decoded)
        assert [item.job_id for item in sources] == [row["job_id"] for row in summaries]
        return "current"

    with finding_read_scope():
        marker = read_once(("evidence", TENANT), object)
        assert _build(SimpleNamespace(_current_id=select_sources), TENANT, None) == "current"
        assert read_once(("evidence", TENANT), object) is marker
