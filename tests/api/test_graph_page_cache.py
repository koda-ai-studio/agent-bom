"""``GET /v1/graph`` node pages are served from a per-process cache of the compressed body.

An entry is keyed by the tenant, the snapshot's paging revision, the
normalized request, the caller's role and the current-estate coverage, so it
can only answer a request whose fresh computation would produce the same
bytes; a re-save issues a new revision and therefore a new key.
"""

from __future__ import annotations

import json
import os

import pytest
from starlette.testclient import TestClient

from agent_bom.api import stores as api_stores
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.routes.graph_routes import page_cache
from agent_bom.api.server import app
from agent_bom.api.store import InMemoryJobStore
from agent_bom.api.stores import set_graph_store
from agent_bom.graph import EntityType, UnifiedNode
from tests.test_graph_drill_scopes import SCAN, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")

SECRET = "test-proxy-secret-with-32-plus-bytes"


def _headers(tenant: str, role: str = "viewer", gzip_ok: bool = True) -> dict[str, str]:
    return {
        "X-Agent-Bom-Role": role,
        "X-Agent-Bom-Subject": f"reader@{tenant}",
        "X-Agent-Bom-Tenant-ID": tenant,
        "X-Agent-Bom-Proxy-Secret": SECRET,
        "Accept-Encoding": "gzip" if gzip_ok else "identity",
    }


@pytest.fixture
def served(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH", "1")
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH_SECRET", SECRET)
    from agent_bom.api.server import configure_api

    configure_api(api_key=None)
    store = SQLiteGraphStore(tmp_path / "graph.db")
    store.save_graph(generate_drill_estate(tenant="tenant-a", accounts=3))
    store.save_graph(generate_drill_estate(tenant="tenant-b", accounts=1))
    original = api_stores._graph_store
    # Reads go through the current-estate view built from the job store; isolate it from other tests' jobs.
    monkeypatch.setattr(api_stores, "_store", InMemoryJobStore())
    set_graph_store(store)
    page_cache.clear()
    calls: list[str] = []
    page_nodes = store.page_nodes

    def counted(*args, **kwargs):
        calls.append(kwargs.get("tenant_id", ""))
        return page_nodes(*args, **kwargs)

    monkeypatch.setattr(store, "page_nodes", counted)
    try:
        yield store, TestClient(app), calls
    finally:
        set_graph_store(original)
        page_cache.clear()


def _get(client, tenant: str, role: str = "viewer", gzip_ok: bool = True, **params):
    response = client.get("/v1/graph", params={"view": "canvas", "scan_id": SCAN, **params}, headers=_headers(tenant, role, gzip_ok))
    assert response.status_code == 200, response.text
    return response


def _fresh(client, tenant: str, **params) -> bytes:
    page_cache.clear()
    try:
        return _get(client, tenant, **params).content
    finally:
        page_cache.clear()


def test_a_repeated_page_is_served_from_the_cache_with_identical_bytes(served):
    _store, client, calls = served
    first = _get(client, "tenant-a")
    second = _get(client, "tenant-a")
    assert calls == ["tenant-a"]
    assert first.content == second.content == _fresh(client, "tenant-a")
    assert second.headers["content-encoding"] == "gzip" and "Accept-Encoding" in second.headers["vary"]
    assert json.loads(second.content)["view"] == "canvas"


def test_a_client_without_gzip_gets_the_same_json(served):
    _store, client, _calls = served
    compressed = _get(client, "tenant-a").content
    plain = _get(client, "tenant-a", gzip_ok=False)
    assert "content-encoding" not in plain.headers
    assert plain.content == compressed


def test_tenants_never_share_an_entry(served):
    _store, client, calls = served
    a, b = _get(client, "tenant-a").json(), _get(client, "tenant-b").json()
    assert calls == ["tenant-a", "tenant-b"]
    assert a["tenant_id"] == "tenant-a" and b["tenant_id"] == "tenant-b"
    assert a["stats"]["total_nodes"] > b["stats"]["total_nodes"]
    assert _get(client, "tenant-b").json() == b and _get(client, "tenant-a").json() == a


def test_roles_and_parameters_are_separate_entries(served):
    _store, client, calls = served
    viewer, admin = _get(client, "tenant-a").content, _get(client, "tenant-a", role="admin").content
    limited = _get(client, "tenant-a", limit=5)
    filtered = _get(client, "tenant-a", entity_types="vulnerability")
    assert len(calls) == 4
    assert viewer == admin
    assert len(limited.json()["pagination"]) and limited.json()["pagination"]["limit"] == 5
    assert {node["entity_type"] for node in filtered.json()["nodes"] if not node.get("context")} == {"vulnerability"}


def test_a_resave_is_a_new_revision_and_never_served_stale(served):
    store, client, calls = served
    before = _get(client, "tenant-a").json()
    graph = generate_drill_estate(tenant="tenant-a", accounts=3)
    graph.add_node(UnifiedNode(id="late-agent", entity_type=EntityType.AGENT, label="late-agent"))
    store.save_graph(graph)
    after = _get(client, "tenant-a").json()
    assert len(calls) == 2
    assert after["stats"]["total_nodes"] == before["stats"]["total_nodes"] + 1
    assert after["snapshot_generation"] != before["snapshot_generation"]


def test_coverage_is_part_of_the_key():
    base = dict(store=object(), tenant="t", identity=("s", "r"), request=("p",), role="viewer")
    assert page_cache.cache_key(**base, coverage={"status": "complete"}) != page_cache.cache_key(
        **base, coverage={"status": "complete", "freshness": "previous_generation"}
    )
    assert page_cache.cache_key(**base, coverage=None) == page_cache.cache_key(**base, coverage=None)


def test_entries_are_bounded_by_bytes(monkeypatch):
    page_cache.clear()
    monkeypatch.setattr(page_cache, "_MAX_BYTES", 3_000)
    for index in range(10):
        page_cache.put(("k", index), os.urandom(1_000))
    assert page_cache.size_bytes() <= 3_000
    assert page_cache.get(("k", 9)) is not None and page_cache.get(("k", 0)) is None
    page_cache.clear()


def test_a_snapshot_without_a_stored_path_index_is_never_cached(served):
    store, client, calls = served
    graph = generate_drill_estate(tenant="tenant-c")
    store.save_graph_streaming(scan_id=SCAN, tenant_id="tenant-c", nodes=iter(list(graph.nodes.values())), edges=iter(list(graph.edges)))
    first, second = _get(client, "tenant-c").content, _get(client, "tenant-c").content
    assert calls == ["tenant-c", "tenant-c"]
    assert first == second
    assert page_cache.size_bytes() == 0
