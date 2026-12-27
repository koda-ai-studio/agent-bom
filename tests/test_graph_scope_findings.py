"""Finding disclosure uses the same scope and issue identities as roll-up badges."""

import pytest

from agent_bom.graph import UnifiedEdge, UnifiedGraph, UnifiedNode
from agent_bom.graph.rollup_node import node_aggregate, scope_findings
from agent_bom.graph.types import EntityType, RelationshipType

pytestmark = pytest.mark.graph_contract("warn")


def test_shared_scope_findings_are_deduplicated_and_suppressions_match_badges():
    graph = UnifiedGraph(scan_id="scope", tenant_id="one")
    for nid, kind in [
        ("agent", EntityType.AGENT),
        ("other", EntityType.AGENT),
        ("server", EntityType.SERVER),
        ("p1", EntityType.PACKAGE),
        ("p2", EntityType.PACKAGE),
        ("v1", EntityType.VULNERABILITY),
        ("v2", EntityType.VULNERABILITY),
    ]:
        attrs = {"vulnerability_id": "CVE-2025-0001", "finding_id": nid} if nid.startswith("v") else {"ecosystem": "npm", "version": "1"}
        graph.add_node(
            UnifiedNode(id=nid, entity_type=kind, label="same-package" if nid.startswith("p") else nid, attributes=attrs, severity="high")
        )
    for source, target, relation in [
        ("agent", "server", RelationshipType.USES),
        ("other", "server", RelationshipType.USES),
        ("server", "p1", RelationshipType.DEPENDS_ON),
        ("server", "p2", RelationshipType.DEPENDS_ON),
        ("p1", "v1", RelationshipType.VULNERABLE_TO),
        ("p2", "v2", RelationshipType.VULNERABLE_TO),
    ]:
        graph.add_edge(UnifiedEdge(source=source, target=target, relationship=relation))
    for suppressed in [frozenset(), frozenset({"v1"}), frozenset({"v1", "v2"})]:
        rows = scope_findings(graph, "agent", suppressed=suppressed)
        aggregate = node_aggregate(graph, "agent", suppressed_finding_ids=suppressed)
        assert aggregate is not None
        assert len(rows) == aggregate.issue_count
        assert len({row["issue_key"] for row in rows}) == len(rows)
    assert len(scope_findings(graph, "agent")) == 1
    assert scope_findings(graph, "agent")[0]["node_ids"] == ["v1", "v2"]
    assert scope_findings(graph, "missing") == []


def test_scope_disclosure_auth_tenants_and_revision_pinning(tmp_path, monkeypatch):
    from uuid import uuid4

    from fastapi.testclient import TestClient

    from agent_bom.api import stores
    from agent_bom.api.graph_store import SQLiteGraphStore
    from agent_bom.api.server import app, configure_api
    from agent_bom.api.stores import set_graph_store

    store = SQLiteGraphStore(tmp_path / "scopes.db")
    for tenant in ["alpha", "beta"]:
        graph = UnifiedGraph(scan_id="same-scan", tenant_id=tenant)
        graph.add_node(UnifiedNode(id="same-node", entity_type=EntityType.AGENT, label=f"{tenant} agent"))
        for index in range(3):
            graph.add_node(
                UnifiedNode(
                    id=f"finding-{index}", entity_type=EntityType.MISCONFIGURATION, label=f"{tenant} finding {index}", severity="high"
                )
            )
            graph.add_edge(UnifiedEdge(source="same-node", target=f"finding-{index}", relationship=RelationshipType.CONTAINS))
        graph.add_node(UnifiedNode(id="child-server", entity_type=EntityType.SERVER, label=f"{tenant} server"))
        graph.add_edge(UnifiedEdge(source="same-node", target="child-server", relationship=RelationshipType.CONTAINS))
        graph.add_edge(UnifiedEdge(source="child-server", target="finding-2", relationship=RelationshipType.CONTAINS))
        store.save_graph(graph)
    original = stores._graph_store
    secret = uuid4().hex
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH", "1")
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH_SECRET", secret)
    monkeypatch.delenv("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", raising=False)
    monkeypatch.delenv("AGENT_BOM_DEMO_ESTATE", raising=False)
    configure_api(api_key=None)
    set_graph_store(store)
    client = TestClient(app)
    params = {"node_id": "same-node", "scan_id": "same-scan", "limit": 1}
    headers = {"X-Agent-Bom-Role": "viewer", "X-Agent-Bom-Tenant-ID": "alpha", "X-Agent-Bom-Proxy-Secret": secret}
    try:
        assert client.get("/v1/graph/scope-findings", params=params).status_code == 401
        for tenant in ["alpha", "beta"]:
            response = client.get("/v1/graph/scope-findings", params=params, headers={**headers, "X-Agent-Bom-Tenant-ID": tenant})
            assert response.status_code == 200
            assert response.json()["findings"][0]["label"] == f"{tenant} finding 0"
            assert response.json()["total"] == 3
        for invalid in (["same-node"], ["outside-scope"], ["child-server"] * 26, ["x" * 2049]):
            assert client.get("/v1/graph/scope-findings", params={**params, "exclude_node_id": invalid}, headers=headers).status_code == 422
        first = client.get("/v1/graph/scope-findings", params=params, headers=headers).json()
        exclusive = client.get(
            "/v1/graph/scope-findings", params={**params, "exclude_node_id": "child-server", "limit": 100}, headers=headers
        )
        assert exclusive.status_code == 200
        assert exclusive.json()["total"] == 2
        assert {row["label"] for row in exclusive.json()["findings"]} == {"alpha finding 0", "alpha finding 1"}
        summaries = client.get(
            "/v1/graph/node-aggregates", params={"scan_id": "same-scan", "node_id": ["same-node", "child-server"]}, headers=headers
        ).json()
        root = next(row for row in summaries["aggregates"] if row["node_id"] == "same-node")
        assert root["aggregate"]["issue_count"] == 3
        assert root["finding_disclosure"] == {
            "issue_count": 2,
            "severity_counts": {"high": 2},
            "exclude_node_ids": ["child-server"],
            "sole_finding": None,
        }
        child = next(row for row in summaries["aggregates"] if row["node_id"] == "child-server")
        # A scope with exactly one disclosed issue names it, so a path can say what was found.
        assert child["finding_disclosure"]["issue_count"] == 1
        sole = child["finding_disclosure"]["sole_finding"]
        assert sole["issue_key"]
        assert sole["label"] and sole["severity"] in child["finding_disclosure"]["severity_counts"]
        assert client.get("/v1/graph/scope-findings", params={**params, "offset": 1}, headers=headers).status_code == 422
        second = client.get(
            "/v1/graph/scope-findings",
            params={
                **params,
                "offset": 1,
                "snapshot_generation": first["snapshot_generation"],
                "finding_revision": first["finding_revision"],
            },
            headers=headers,
        )
        assert second.status_code == 200
        assert second.json()["total"] == 3
        assert second.json()["findings"][0]["node_ids"] == ["finding-1"]
        assert second.json()["findings"][0]["label"] == "alpha finding 1"
        stale = {**params, "snapshot_generation": first["snapshot_generation"], "finding_revision": "stale"}
        assert client.get("/v1/graph/scope-findings", params=stale, headers=headers).status_code == 409
        assert client.get("/v1/graph/scope-findings", params={**params, "snapshot_generation": "stale"}, headers=headers).status_code == 409
    finally:
        set_graph_store(original)


def test_scope_exclusions_validate_containment_on_full_snapshot_fallback(monkeypatch):
    from fastapi import HTTPException

    from agent_bom.api.routes.graph_routes import node_aggregates as routes

    graph = UnifiedGraph(scan_id="scan", tenant_id="tenant")
    for nid in ("root", "child", "unrelated"):
        graph.add_node(UnifiedNode(id=nid, entity_type=EntityType.AGENT, label=nid))
    graph.add_edge(UnifiedEdge(source="root", target="child", relationship=RelationshipType.CONTAINS))
    # The bounded-store helper deliberately returns the full snapshot on fallback.
    monkeypatch.setattr(routes, "containment_drilldown_graph", lambda *a, **kw: graph)
    with pytest.raises(HTTPException) as error:
        routes._scope_findings(None, tenant="tenant", scan_id="scan", node_id="root", suppressed=frozenset(), excluded=("unrelated",))
    assert error.value.status_code == 422
    rows, missing = routes._aggregates(
        None, tenant="tenant", scan_id="scan", node_ids=["root", "child", "unrelated"], suppressed=frozenset()
    )
    assert not missing
    assert rows[0]["finding_disclosure"]["exclude_node_ids"] == ["child"]
    assert rows[1]["finding_disclosure"]["exclude_node_ids"] == []


def test_workloads_count_the_findings_of_the_image_they_run():
    """A workload's badge includes its image's package CVEs, for direct package and image links alike."""
    graph = UnifiedGraph(scan_id="images", tenant_id="one")
    containers = {"web": "workload", "worker": "workload", "portal": "workload", "image": "image"}
    for nid, kind in containers.items():
        graph.add_node(UnifiedNode(id=nid, entity_type=EntityType.CONTAINER, label=nid, attributes={"container_kind": kind}))
    for nid in ("pkg", "direct"):
        graph.add_node(UnifiedNode(id=nid, entity_type=EntityType.PACKAGE, label=nid, attributes={"ecosystem": "npm", "version": "1"}))
    for nid, cve in (("v1", "CVE-2025-0001"), ("v2", "CVE-2025-0002")):
        graph.add_node(
            UnifiedNode(
                id=nid,
                entity_type=EntityType.VULNERABILITY,
                label=cve,
                attributes={"vulnerability_id": cve, "finding_id": nid},
                severity="critical",
            )
        )
    for source, target, relation in [
        ("web", "image", RelationshipType.DEPENDS_ON),
        ("worker", "image", RelationshipType.RUNS),
        ("image", "pkg", RelationshipType.CONTAINS),
        ("pkg", "v1", RelationshipType.VULNERABLE_TO),
        ("portal", "direct", RelationshipType.DEPENDS_ON),
        ("direct", "v2", RelationshipType.VULNERABLE_TO),
    ]:
        graph.add_edge(UnifiedEdge(source=source, target=target, relationship=relation))
    for workload, cve in (("web", "CVE-2025-0001"), ("worker", "CVE-2025-0001"), ("portal", "CVE-2025-0002")):
        aggregate = node_aggregate(graph, workload)
        assert aggregate is not None
        assert aggregate.issue_count == 1, workload
        rows = scope_findings(graph, workload)
        assert len(rows) == 1 and cve in str(rows[0])
    image = node_aggregate(graph, "image")
    assert image is not None and image.issue_count == 1


def _nested_estate(packages: int = 3) -> UnifiedGraph:
    graph = UnifiedGraph(scan_id="nested", tenant_id="one")
    graph.add_node(UnifiedNode(id="agent", entity_type=EntityType.AGENT, label="agent"))
    graph.add_node(UnifiedNode(id="server", entity_type=EntityType.SERVER, label="server"))
    graph.add_edge(UnifiedEdge(source="agent", target="server", relationship=RelationshipType.USES))
    for index in range(packages):
        package, finding = f"p{index}", f"v{index}"
        package_attrs = {"ecosystem": "npm", "version": "1"}
        graph.add_node(UnifiedNode(id=package, entity_type=EntityType.PACKAGE, label=package, attributes=package_attrs))
        graph.add_node(
            UnifiedNode(
                id=finding,
                entity_type=EntityType.VULNERABILITY,
                label=f"CVE-2025-000{index}",
                severity="high",
                attributes={"vulnerability_id": f"CVE-2025-000{index}", "finding_id": finding},
            )
        )
        graph.add_edge(UnifiedEdge(source="server", target=package, relationship=RelationshipType.DEPENDS_ON))
        graph.add_edge(UnifiedEdge(source=package, target=finding, relationship=RelationshipType.VULNERABLE_TO))
    return graph


def test_path_hops_share_one_finding_index_and_one_store_load(monkeypatch):
    """A path's hops are nested scopes: whole-graph passes and store loads must not repeat per hop."""
    from agent_bom.api.routes.graph_routes import node_aggregates as route
    from agent_bom.graph import rollup, rollup_issues

    graph = _nested_estate()
    index_builds, loads = [], []
    real_index = rollup_issues.build_finding_index
    monkeypatch.setattr(rollup, "build_finding_index", lambda *a, **k: index_builds.append(1) or real_index(*a, **k))
    monkeypatch.setattr(route, "containment_drilldown_graph", lambda store, **kwargs: loads.append(kwargs["node_id"]) or graph)

    rows, missing = route._aggregates(None, tenant="one", scan_id="nested", node_ids=["agent", "server", "p0"], suppressed=frozenset())

    assert missing == []
    assert loads == ["agent"]
    assert len(index_builds) == 1
    disclosed = {row["node_id"]: row["finding_disclosure"] for row in rows}
    assert disclosed["p0"]["issue_count"] == 1
    assert disclosed["server"]["issue_count"] == 2
    assert disclosed["server"]["exclude_node_ids"] == ["p0"]
    assert disclosed["agent"]["issue_count"] == 0
    for row in rows:
        assert row["aggregate"] == node_aggregate(graph, row["node_id"]).to_dict()


def test_scope_index_matches_per_call_disclosure():
    from agent_bom.graph.rollup_node import ScopeIndex

    graph = _nested_estate(4)
    for suppressed in [frozenset(), frozenset({"v1"})]:
        index = ScopeIndex(graph, suppressed)
        for node_id, excluded in [("agent", ("server",)), ("server", ("p0", "p2")), ("p3", ()), ("missing", ())]:
            rows = scope_findings(graph, node_id, suppressed=suppressed, exclude_node_ids=excluded)
            assert index.findings(node_id, excluded) == rows
            disclosure = index.disclosure(node_id, excluded)
            assert disclosure["issue_count"] == len(rows)
            assert sum(disclosure["severity_counts"].values()) == len(rows)


def test_scope_reads_bound_the_scan_identifier():
    from agent_bom.api.server import app

    paths = app.openapi()["paths"]
    for path in ("/v1/graph/node-aggregates", "/v1/graph/scope-findings"):
        scan_id = next(param for param in paths[path]["get"]["parameters"] if param["name"] == "scan_id")
        schema = scan_id["schema"].get("anyOf", [scan_id["schema"]])[0]
        assert schema.get("maxLength") == 256, path


def test_disclosure_names_a_scope_s_only_finding():
    from agent_bom.graph.rollup_node import ScopeIndex

    index = ScopeIndex(_nested_estate(2))
    assert index.disclosure("p0")["sole_finding"] == {
        "issue_key": index.findings("p0")[0]["issue_key"],
        "label": "CVE-2025-0000",
        "severity": "high",
    }
    assert index.disclosure("server")["sole_finding"] is None
    assert index.disclosure("server", ("p1",))["sole_finding"] == {
        "issue_key": index.findings("p0")[0]["issue_key"],
        "label": "CVE-2025-0000",
        "severity": "high",
    }


def test_scope_findings_pages_reuse_one_disclosure_and_refuse_unknown_params(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from agent_bom.api import stores
    from agent_bom.api.graph_store import SQLiteGraphStore
    from agent_bom.api.routes.graph_routes import node_aggregates as route
    from agent_bom.api.server import app, configure_api
    from agent_bom.api.stores import set_graph_store

    store = SQLiteGraphStore(tmp_path / "pages.db")
    graph = _nested_estate(5)
    graph.tenant_id = "default"
    store.save_graph(graph)
    original = stores._graph_store
    monkeypatch.setenv("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", "1")
    monkeypatch.delenv("AGENT_BOM_DEMO_ESTATE", raising=False)
    configure_api(api_key=None)
    set_graph_store(store)
    builds = []
    real = route._scope_findings
    monkeypatch.setattr(route, "_scope_findings", lambda *a, **k: builds.append(1) or real(*a, **k))
    client = TestClient(app)
    try:
        first = client.get("/v1/graph/scope-findings", params={"node_id": "server", "scan_id": "nested", "limit": 2})
        assert first.status_code == 200, first.text
        body = first.json()
        assert body["total"] == 5
        seen = [row["issue_key"] for row in body["findings"]]
        for offset in (2, 4):
            page = client.get(
                "/v1/graph/scope-findings",
                params={
                    "node_id": "server",
                    "scan_id": "nested",
                    "limit": 2,
                    "offset": offset,
                    "snapshot_generation": body["snapshot_generation"],
                    "finding_revision": body["finding_revision"],
                },
            )
            assert page.status_code == 200, page.text
            seen += [row["issue_key"] for row in page.json()["findings"]]
        assert len(seen) == len(set(seen)) == 5
        assert len(builds) == 1
        unknown = client.get("/v1/graph/scope-findings", params={"node_id": "server", "severity": "critical"})
        assert unknown.status_code == 422
    finally:
        set_graph_store(original)
