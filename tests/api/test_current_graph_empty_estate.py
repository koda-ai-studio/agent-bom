"""A proven empty first page needs no worker. Stored empty generations still skip the rebuild child."""

from __future__ import annotations

import threading

import pytest

from agent_bom.api import current_graph_builds, current_graph_materialize, stores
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


def test_new_tenant_first_canvas_read_is_served_while_the_child_is_slow(
    estate,  # noqa: F811
    empty_estate_client,  # noqa: F811
    private_build_queue,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    # Exercise the normal request deadline. Synchronize on a real outstanding
    # rebuild instead of treating 500 ms of runner time as evidence of one.
    monkeypatch.delenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", raising=False)
    entered, release = threading.Event(), threading.Event()
    calls = []

    def slow_child(_entry, _graph_db, _cache_path, tenant, *_args):
        calls.append(tenant)
        entered.set()
        assert release.wait(15)
        return None

    monkeypatch.setattr(current_graph_materialize, "_child_runner", slow_child)
    record(estate, 8, "repo-a", "other-tenant-package")
    record(estate, 9, "repo-b", "second-package")
    building = private_build_queue.submit(stores._get_graph_store(), TENANT)
    assert building is not None
    try:
        assert entered.wait(5)
        response = empty_estate_client.get("/v1/graph?limit=100&view=canvas", headers=proxy_headers(role="analyst", tenant="brand-new"))
        assert response.status_code == 200, response.text
        assert not building.done()
        assert calls == [TENANT]
    finally:
        release.set()
    assert building.result(timeout=10).startswith("current-estate:")
    body = response.json()
    assert body["evidence_scope"] == "current_estate"
    assert body["scan_id"].startswith("current-estate:")
    assert body["nodes"] == [] and body["edges"] == []
    assert "freshness" not in body["collection_coverage"]


def test_empty_tenant_not_queued_behind_unrelated_rebuilds(estate, empty_estate_client, private_build_queue, monkeypatch):  # noqa: F811
    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.delenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", raising=False)
    release = threading.Event()
    busy = [private_build_queue.executor.submit(release.wait, 15) for _ in range(2)]
    try:
        response = empty_estate_client.get("/v1/graph?limit=100&view=canvas", headers=proxy_headers(role="analyst", tenant="brand-new"))
        assert response.status_code == 200, response.text
        assert response.json()["nodes"] == []
        assert not any(task.done() for task in busy)
    finally:
        release.set()


def test_empty_tenant_wait_budget_still_bounds_a_blocked_projection(estate, empty_estate_client, private_build_queue, monkeypatch):  # noqa: F811
    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", "500")
    entered, release = threading.Event(), threading.Event()
    materialize = CurrentGraphStore._materialize

    def held(store, tenant, *args, **kwargs):
        if tenant == "brand-new":
            entered.set()
            assert release.wait(10)
        return materialize(store, tenant, *args, **kwargs)

    monkeypatch.setattr(CurrentGraphStore, "_materialize", held)
    headers = proxy_headers(role="analyst", tenant="brand-new")
    url = "/v1/graph?limit=100&view=canvas"
    try:
        # A first page has no dependency on the writer. Pin its generation
        # to exercise the real projection deadline and recovery.
        first = empty_estate_client.get(url, headers=headers)
        assert first.status_code == 200, first.text
        assert not entered.is_set()
        generation = first.json()["snapshot_generation"]
        pinned_url = url + "&snapshot_generation=" + generation
        response = empty_estate_client.get(pinned_url, headers=headers)
        assert entered.wait(5)
        assert response.status_code == 503
        assert response.headers["Retry-After"] == "1"
        assert response.json()["error"]["details"]["code"] == "current_estate_building"
    finally:
        release.set()
    assert private_build_queue.wait_idle(10)
    retry = empty_estate_client.get(pinned_url, headers=headers)
    assert retry.status_code == 200
    assert retry.json()["snapshot_generation"] == generation
    assert retry.json()["nodes"] == []


@pytest.mark.parametrize("blocked", ["empty-worker", "projection-writer"])
def test_first_page_needs_no_background_build_or_projection_write(estate, empty_estate_client, monkeypatch, blocked):  # noqa: F811
    from contextlib import ExitStack
    from unittest.mock import Mock

    from agent_bom.db.graph_write_admission import graph_writer_admission

    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", "500")
    record(estate, 9, "repo-a", "other-tenant-package")
    store = stores._get_graph_store()
    submit = Mock(wraps=current_graph_builds._QUEUE.submit)
    monkeypatch.setattr(current_graph_builds._QUEUE, "submit", submit)
    headers = proxy_headers(role="analyst", tenant="brand-new")
    url = "/v1/graph?limit=100&view=canvas"
    with ExitStack() as stack:
        if blocked == "empty-worker":
            release = threading.Event()
            busy = current_graph_builds._EMPTY_READS.submit(release.wait, 10)
            stack.callback(release.set)
        else:
            stack.enter_context(graph_writer_admission(store._cache_path))
        response = empty_estate_client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        if blocked == "empty-worker":
            assert not busy.done()
        submit.assert_not_called()
    body = response.json()
    assert body["nodes"] == body["edges"] == []
    assert body["collection_coverage"]["status"] == "unknown"
    assert body["scan_id"] == "current-estate:" + body["snapshot_generation"]
    # Materialize outside the request budget, then compare the pinned page.
    assert store.latest_snapshot_id(tenant_id="brand-new") == body["scan_id"]
    pinned = empty_estate_client.get(url + "&snapshot_generation=" + body["snapshot_generation"], headers=headers)
    assert pinned.status_code == 200, pinned.text
    expected = pinned.json()
    expected_created_at = expected.pop("created_at", None)
    body_created_at = body.pop("created_at", None)
    assert expected_created_at
    assert body_created_at
    assert body == expected


@pytest.mark.parametrize("sqlite", [False, True])
def test_first_page_rechecks_evidence_and_rejects_a_stale_empty_pin(estate, empty_estate_client, monkeypatch, sqlite, tmp_path):  # noqa: F811
    from agent_bom.api.store import SQLiteJobStore

    if sqlite:
        estate = SQLiteJobStore(str(tmp_path / "jobs.db")), estate[1]
    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    headers = proxy_headers(role="analyst", tenant=TENANT)
    url = "/v1/graph?view=canvas"
    empty = empty_estate_client.get(url, headers=headers)
    assert empty.status_code == 200
    generation = empty.json()["snapshot_generation"]
    record(estate, 9, "repo-a", "first-package")
    current = empty_estate_client.get(url, headers=headers)
    assert current.status_code == 200, current.text
    assert [node["id"] for node in current.json()["nodes"]] == ["first-package"]
    assert current.json()["snapshot_generation"] != generation
    assert empty_estate_client.get(url + "&snapshot_generation=" + generation, headers=headers).status_code == 409


def test_first_page_does_not_hide_an_arriving_scan(estate, empty_estate_client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    identity = estate[1].snapshot_identity

    def record_after_read(**kwargs):
        result = identity(**kwargs)
        monkeypatch.setattr(estate[1], "snapshot_identity", identity)
        record(estate, 9, "repo-a", "arriving-package")
        return result

    monkeypatch.setattr(estate[1], "snapshot_identity", record_after_read)
    headers = proxy_headers(role="analyst", tenant=TENANT)
    response = empty_estate_client.get("/v1/graph", headers=headers)
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "current_estate_generation_rotating"
    assert response.headers["retry-after"] == "1"
    current = empty_estate_client.get("/v1/graph", headers=headers)
    assert [node["id"] for node in current.json()["nodes"]] == ["arriving-package"]


@pytest.mark.parametrize("missing", ["graph", "job"])
def test_one_sided_evidence_is_not_a_new_tenant(estate, empty_estate_client, monkeypatch, missing):  # noqa: F811
    from agent_bom.api.store import InMemoryJobStore
    from tests.api.test_scan_job_sla_history import job

    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    if missing == "graph":
        estate[0].put(job(9, tenant=TENANT, findings=[]))
    else:
        record(estate, 9, "repo-a", "legacy-package")
        monkeypatch.setattr(stores, "_store", InMemoryJobStore())
    response = empty_estate_client.get("/v1/graph?view=canvas", headers=proxy_headers(role="analyst", tenant=TENANT))
    assert response.status_code == 200, response.text
    body = response.json()
    if missing == "graph":
        assert body["collection_coverage"]["status"] == "partial"
        assert "graph_evidence_unavailable" in body["collection_coverage"]["reason_codes"]
    else:
        assert [node["id"] for node in body["nodes"]] == ["legacy-package"]


def test_pinned_empty_page_waits_only_for_its_budget(estate, empty_estate_client, private_build_queue, monkeypatch):  # noqa: F811
    from agent_bom.db.graph_write_admission import graph_writer_admission

    monkeypatch.setattr(stores, "_store", estate[0])
    monkeypatch.setattr(stores, "_graph_store", estate[1])
    monkeypatch.setenv("AGENT_BOM_CURRENT_GRAPH_BUILD_WAIT_MS", "500")
    store = stores._get_graph_store()
    headers = proxy_headers(role="analyst", tenant=TENANT)
    url = "/v1/graph?limit=100&view=canvas"
    with graph_writer_admission(store._cache_path):
        first = empty_estate_client.get(url, headers=headers)
        assert first.status_code == 200, first.text
        generation = first.json()["snapshot_generation"]
        pinned_url = url + "&snapshot_generation=" + generation
        waiting = empty_estate_client.get(pinned_url, headers=headers)
        assert waiting.status_code == 503, waiting.text
        assert waiting.json()["detail"]["code"] == "current_estate_building"
        assert waiting.headers["retry-after"] == "1"
    assert private_build_queue.wait_idle(10)
    retry = empty_estate_client.get(pinned_url, headers=headers)
    assert retry.status_code == 200, retry.text
    assert retry.json()["snapshot_generation"] == generation
    assert retry.json()["nodes"] == []
