"""Compare read-only API and MCP results against one settled estate per worker.

Exception approvals and revocations stay on a fresh database per test in
test_demo_estate_suppression_parity. Do not mix the two client lifetimes.
"""

from __future__ import annotations

import asyncio
import json
import time

from fastapi.testclient import TestClient

from agent_bom.api.graph_page_stack import STACK_FANOUT
from agent_bom.demo_estate.showcase_ids import showcase_agent_id
from tests._demo_estate_fixtures import VIEWER, demo_graph_get
from tests._demo_estate_reads import _TENANT, REQUESTS_CVE, _get, _mcp_blast, _open_requests_rows


def test_mcp_blast_radius_holders_are_per_occurrence(shared_demo_estate_client: TestClient) -> None:
    client = shared_demo_estate_client
    rest = {row["id"]: row for row in _open_requests_rows(client)}
    mcp = _mcp_blast(REQUESTS_CVE)
    assert mcp["blast_radii"]
    for row in mcp["blast_radii"]:
        expected = rest[row["finding_id"]]
        assert sorted(row["affected_servers"]) == sorted(expected.get("affected_servers") or []), row["finding_id"]
        assert sorted(row["affected_agents"]) == sorted(expected.get("affected_agents") or []), row["finding_id"]
        scale = row["risk_scale"]
        assert 0 <= float(row["risk_score"]) <= 10, row["risk_score"]
        assert scale["risk_score"] == "0-10"
        if row.get("effective_reach_score") is not None:
            assert scale["effective_reach_score"] == "0-100"


_IMDS_INSTANCE = "cloud_resource:aws:aws_instance:111122223333/us-east-1/i-0de00000000000000"


def test_rollup_entities_count_their_own_occurrences(shared_demo_estate_client: TestClient) -> None:
    client = shared_demo_estate_client
    view = _get(client, "/v1/graph/rollup", limit=500)
    summary, entries = view["summary"], {entry["id"]: entry for entry in view["top_level"]}
    occurrences = _get(client, "/v1/findings", limit=1)["total"]
    assert summary["finding_occurrence_count"] == occurrences

    production = _get(client, "/v1/graph/rollup", node="env:production", limit=500)
    cursor = next(child for child in production["children"] if child["id"] == showcase_agent_id("cursor"))["aggregate"]
    # Its own five package occurrences plus the drift incident it exhibits, never the estate's 257.
    assert cursor["finding_occurrence_count"] == cursor["issue_count"] == 6, cursor
    # Every occurrence lands in some top-level entry; shared servers are reported, not hidden.
    metadata = view["aggregate_count_metadata"]
    assert metadata["distinct_finding_occurrences"] == occurrences
    assert sum(entry["aggregate"]["finding_occurrence_count"] for entry in entries.values()) == metadata["finding_occurrence_memberships"]
    # Every agent, its drift incidents and the showcase checks belong to the estate's organization. Only the runtime
    # sensor hosts stay outside it: they name a host by host name alone, an unresolved correlation candidate with no
    # account to sit under, so they are their own top-level entries.
    orgs = [entry for entry in entries.values() if entry["entity_type"] == "org"]
    assert len(orgs) == 1, [entry["id"] for entry in orgs]
    outside = {nid: entry["aggregate"]["finding_occurrence_count"] for nid, entry in entries.items() if entry["entity_type"] != "org"}
    holding = {nid: count for nid, count in outside.items() if count}
    assert all(nid.startswith("cloud_resource:sensor:") for nid in holding), holding
    assert orgs[0]["aggregate"]["finding_occurrence_count"] + sum(holding.values()) == occurrences
    assert metadata["occurrences_additive"] is True

    assert not [nid for nid in entries if nid.startswith("misconfig:cloud_security:demo-compute-imds-")]
    from agent_bom.api import stores as api_stores

    graph = api_stores._get_graph_store().load_graph(tenant_id=_TENANT, scan_id="")
    parent = next(
        edge.source for edge in graph.edges if edge.target == _IMDS_INSTANCE and str(edge.relationship.value) in {"contains", "owns"}
    )
    drilled = _get(client, "/v1/graph/rollup", node=parent, limit=500)
    instance = next(child for child in drilled["children"] if child["id"] == _IMDS_INSTANCE)
    held = [node for node in graph.nodes.values() if _IMDS_INSTANCE in ((node.attributes or {}).get("finding_ids_by_asset") or {})]
    assert instance["aggregate"]["issue_count"] == len(held) == 2, [node.id for node in held]


def test_overview_headline_reads_one_labelled_basis(shared_demo_estate_client: TestClient) -> None:
    overview = _get(shared_demo_estate_client, "/v1/overview")
    headline, issues = overview["headline"], overview["issue_counts"]
    assert headline["basis"] == "issue_groups"
    assert (headline["critical"], headline["high"], headline["kev"]) == (issues["critical"], issues["high"], issues["kev"])
    assert headline["critical_high"] == issues["critical"] + issues["high"]


def _context_graph(**kwargs: object) -> dict:
    from agent_bom.mcp_tools.analysis import context_graph_impl

    async def no_local_scan(*_args):  # pragma: no cover - the persisted estate must answer
        raise AssertionError("context_graph fell back to a local scan")

    return json.loads(
        asyncio.run(context_graph_impl(tenant_id=_TENANT, _run_scan_pipeline=no_local_scan, _truncate_response=lambda text: text, **kwargs))
    )


def test_mcp_context_graph_pages_the_current_estate_rest_serves(shared_demo_estate_client: TestClient) -> None:
    client = shared_demo_estate_client
    estate_agents = _get(client, "/v1/posture/counts")["agents"]["total"]
    seen: list[str] = []
    generation = _get(client, "/v1/graph", entity_types="agent", limit=1)["snapshot_generation"]
    for offset in range(0, estate_agents, 40):
        payload = _context_graph(offset=offset, limit=40)
        assert payload["source"] == "current_estate_graph"
        rest = _get(client, "/v1/graph", entity_types="agent", offset=offset, limit=40, snapshot_generation=generation)
        # REST returns the ranked page first, then containment ancestors and the
        # off-page endpoints of returned edges (``completeness`` counts each).
        # MCP pages the same ranked set; the extras are context, not page members.
        ranked = rest["nodes"][: rest["completeness"]["ranked"]]
        rest_agents = sorted(node["label"] for node in ranked if node["entity_type"] == "agent")
        extra_agents = [node for node in rest["nodes"][len(ranked) :] if node["entity_type"] == "agent"]
        agents = sorted(node["label"] for node in payload["nodes"] if node["kind"] == "agent")
        assert agents == rest_agents, offset
        assert len(extra_agents) <= rest["completeness"]["endpoint_nodes"] + rest["completeness"]["context_nodes"], offset
        assert len(agents) == min(40, estate_agents - offset) == rest["pagination"]["limit"] - max(0, offset + 40 - estate_agents)
        coverage = payload["estate_coverage"]
        assert coverage["current_estate_agents"] == estate_agents == rest["pagination"]["total"]
        assert coverage["agents_in_view"] == payload["stats"]["agent_count"] == len(agents)
        last_page = offset + 40 >= estate_agents
        assert payload["pagination"]["has_more"] is (not last_page)
        assert payload["completeness"]["complete"] is (last_page and offset == 0), payload["completeness"]
        seen.extend(agents)
    assert len(seen) == len(set(seen)) == estate_agents

    # The estate context carries the agents' servers and their advisories, not only the agent nodes.
    first = _context_graph(offset=0, limit=100)
    kinds = {node["kind"] for node in first["nodes"]}
    assert {"agent", "server", "vulnerability"} <= kinds, kinds
    cursor = next(node for node in first["nodes"] if node["kind"] == "agent" and node["label"] == "Cursor")
    assert any(edge["source"] == cursor["id"] for edge in first["edges"])


# The demo compute lane's side scan names this VM by its workload id; inventory
# canonicalizes it under the account-scoped instance key.
_RETIRED_ID = "cloud_resource:aws:cwpp:instance:i-0de00000000000000"


def test_default_node_read_resolves_a_retired_id(shared_demo_estate_client: TestClient) -> None:
    response = shared_demo_estate_client.get(f"/v1/graph/node/{_RETIRED_ID}")
    # The full demo may need more than the request's bounded build wait. This
    # test owns alias semantics; the first-read suite owns latency budgets.
    for _ in range(30):
        if response.status_code != 503:
            break
        assert response.json()["error"]["details"]["code"] == "current_estate_building", response.text
        assert response.headers["Retry-After"] == "1"
        time.sleep(1)
        response = shared_demo_estate_client.get(f"/v1/graph/node/{_RETIRED_ID}")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["resolved_from"] == _RETIRED_ID
    assert body["node"]["id"] != _RETIRED_ID


def test_default_page_shows_a_cve_with_its_full_stack(shared_demo_estate_client: TestClient) -> None:
    payload = shared_demo_estate_client.get("/v1/graph", headers=VIEWER).json()
    types = {str(n["id"]): str(n["entity_type"]) for n in payload["nodes"]}
    parents: dict[str, set[str]] = {}
    for edge in payload["edges"]:
        source, target, rel = str(edge["source"]), str(edge["target"]), str(edge["relationship"])
        if rel == "affects":
            source, target = target, source
        parents.setdefault(target, set()).add(source)

    def chain(node_id: str, wanted: tuple[str, ...]) -> bool:
        if not wanted:
            return True
        return any(types.get(p) in wanted[0].split("|") and chain(p, wanted[1:]) for p in parents.get(node_id, ()))

    cves = [nid for nid, kind in types.items() if kind == "vulnerability"]
    assert cves, "the default page carries no CVEs, so this proves nothing"
    with_package = [c for c in cves if chain(c, ("package",))]
    assert len(with_package) >= len(cves) * 0.9, f"{len(cves) - len(with_package)} of {len(cves)} CVEs have no package"
    assert any(chain(c, ("package", "server", "agent")) for c in cves), "no CVE reaches package -> server -> agent"
    stack = payload["completeness"]["stack_context"]
    assert stack["nodes"] > 0 and stack["fanout_limit"] == STACK_FANOUT
    completeness = payload["completeness"]
    assert completeness["context_nodes"] == len(payload["nodes"]) - completeness["ranked"] - completeness["endpoint_nodes"]


_STORY_CVE = "CVE-2020-14343"


def _agent_row(client: TestClient, agent: str) -> dict:
    detail = client.get(f"/v1/agents/{agent}", headers=VIEWER)
    assert detail.status_code == 200, detail.text
    rows = [row for row in detail.json().get("blast_radius") or [] if row.get("vulnerability_id") == _STORY_CVE]
    assert rows, f"{agent} has no {_STORY_CVE} blast radius row"
    return rows[0]


def test_story_credentials_are_the_credentials_affected_servers_hold(shared_demo_estate_client: TestClient) -> None:
    story = shared_demo_estate_client.get(
        "/v1/graph/exploit-story", params={"node": f"vuln:{_STORY_CVE}", "package": "pkg:pypi:pyyaml@5.3"}, headers=VIEWER
    )
    assert story.status_code == 200, story.text
    groups = {group["kind"]: group for group in story.json()["at_risk"]["groups"]}
    story_credentials = {item["label"] for item in groups["credentials"]["items"]}
    assert groups["credentials"]["count"] == len(story_credentials) == 4

    held: set[str] = set()
    for agent in ("cursor", "data-pipeline"):
        row = _agent_row(shared_demo_estate_client, agent)
        # The advisory carries no impact CWE, so the scan asserts no exposure;
        # the drawer and remediation plan label that count as impact-filtered.
        assert row["exposed_credentials"] == []
        assert row["impact_category"] == "unknown"
        held.update(row["all_server_credentials"])
    assert held == story_credentials


def test_demo_estate_walk_is_bounded_and_ranks_every_node_once(shared_demo_estate_client: TestClient) -> None:
    from tests.test_graph_page_context_bound import assert_bounded_marked_page

    params: dict = {"limit": 1000}
    ranked: list[str] = []
    total = None
    for _ in range(20):
        body = demo_graph_get(shared_demo_estate_client, "/v1/graph", params).json()
        ranked += assert_bounded_marked_page(body, 1000)
        assert len(body["nodes"]) <= 1000 + body["completeness"]["context_limit"] + len(body["edges"])
        total = body["pagination"]["total"]
        if not body["pagination"]["has_more"]:
            break
        params = {"limit": 1000, "cursor": body["pagination"]["next_cursor"]}
    assert total and len(ranked) == len(set(ranked)) == total
