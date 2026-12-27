"""A tenant with no completed scan gets its empty current estate at once.

Its projection has no source to load, so it is written in the API process and
never waits for the rebuild child: the first child build after start spawns an
interpreter, which under concurrent pushes outlived the read's wait and turned
a new tenant's first graph read into a 503 ``current_estate_building``.
"""

from __future__ import annotations

from agent_bom.api import current_graph_materialize
from agent_bom.api.current_graph import CurrentGraphStore
from agent_bom.api.finding_read_context import finding_read_scope
from agent_bom.core.estate_read_boundary import estate_read_boundary
from tests.api.test_current_graph_estate import estate, record  # noqa: F401
from tests.api.test_current_graph_unpinned_reads import TENANT, private_build_queue  # noqa: F401
from tests.auth_helpers import proxy_headers
from tests.test_api_read_contracts import empty_estate_client  # noqa: F401


def _child_runner_calls(monkeypatch) -> list[str]:
    calls: list[str] = []

    def runner(_entry, _graph_db, _cache_path, tenant, *_args):
        calls.append(tenant)
        return None  # children not used: assemble in this process

    monkeypatch.setattr(current_graph_materialize, "_child_runner", runner)
    return calls


def test_evidence_free_projection_is_written_without_the_rebuild_child(estate, monkeypatch):  # noqa: F811
    calls = _child_runner_calls(monkeypatch)
    # Two targets: a one-source projection is copied in SQL and never reaches the child either way.
    record(estate, 8, "repo-a", "package-a")
    record(estate, 9, "repo-b", "package-b")
    store = CurrentGraphStore(estate[1], estate[0])
    with estate_read_boundary(), finding_read_scope():
        empty = store.latest_snapshot_id(tenant_id="brand-new")
        stats = store.snapshot_stats(tenant_id="brand-new")
        nodes = store.load_graph(tenant_id="brand-new").nodes
    assert empty.startswith("current-estate:")
    assert stats["evidence_scope"] == "current_estate"
    assert nodes == {}
    assert calls == []
    # A tenant with evidence still assembles through the child where pushes ingest in children.
    with estate_read_boundary(), finding_read_scope():
        assert store.latest_snapshot_id(tenant_id=TENANT).startswith("current-estate:")
    assert calls == [TENANT]


def test_new_tenant_first_canvas_read_is_served_while_the_child_is_slow(estate, empty_estate_client, monkeypatch):  # noqa: F811
    from agent_bom.api import stores

    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", "500")

    def spawning_child(*_args):
        raise AssertionError("an evidence-free projection must not wait for the rebuild child")

    monkeypatch.setattr(current_graph_materialize, "_child_runner", spawning_child)
    record(estate, 9, "repo-a", "other-tenant-package")
    response = empty_estate_client.get("/v1/graph?limit=100&view=canvas", headers=proxy_headers(role="analyst", tenant="brand-new"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["evidence_scope"] == "current_estate"
    assert body["scan_id"].startswith("current-estate:")
    assert body["nodes"] == [] and body["edges"] == []
    assert "freshness" not in body["collection_coverage"]


def test_empty_tenant_not_queued_behind_unrelated_rebuilds(estate, empty_estate_client, private_build_queue, monkeypatch):  # noqa: F811
    import threading

    from agent_bom.api import stores

    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", "500")
    release = threading.Event()
    busy = [private_build_queue.executor.submit(release.wait, 6) for _ in range(2)]
    try:
        response = empty_estate_client.get("/v1/graph?limit=100&view=canvas", headers=proxy_headers(role="analyst", tenant="brand-new"))
        assert response.status_code == 200, response.text
        assert response.json()["nodes"] == []
        assert not any(task.done() for task in busy)
    finally:
        release.set()
