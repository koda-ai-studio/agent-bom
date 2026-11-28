"""Identity contracts over one seeded demo estate: diffs, exports and path ids join on canonical ids."""

from __future__ import annotations

from starlette.testclient import TestClient

from agent_bom.demo_estate.showcase_graph import SHOWCASE_BASELINE_SCAN_ID
from tests._demo_estate_fixtures import VIEWER


def _diff_nodes(client: TestClient, change: str) -> list[dict]:
    rows: list[dict] = []
    cursor = None
    while True:
        params = {"old": SHOWCASE_BASELINE_SCAN_ID, "new": "showcase", "view": "detail", "kind": "node", "change": change, "limit": 200}
        if cursor:
            params["cursor"] = cursor
        response = client.get("/v1/graph/diff", headers=VIEWER, params=params)
        assert response.status_code == 200, response.text
        payload = response.json()
        rows.extend(payload["items"])
        cursor = payload["pagination"]["next_cursor"]
        if not cursor:
            return rows


def test_showcase_diff_never_reports_a_renamed_node_as_removed(shared_demo_estate_client: TestClient) -> None:
    removed = _diff_nodes(shared_demo_estate_client, "removed")
    added = {row["id"] for row in _diff_nodes(shared_demo_estate_client, "added")}
    # The showcase re-keys 12 EC2 instances; each old id is an alias of its new node.
    assert len(removed) == 3
    for row in removed:
        lookup = shared_demo_estate_client.get(
            "/v1/graph/node-context", headers=VIEWER, params={"node_id": row["id"], "scan_id": "showcase"}
        )
        body = lookup.json() if lookup.status_code == 200 else {}
        assert body.get("resolved_from") != row["id"], f"{row['id']} is an alias of a showcase node yet reported removed"
    assert not {row["id"] for row in removed} & added


def test_showcase_attack_path_rows_have_unique_exposure_ids(shared_demo_estate_client: TestClient) -> None:
    ids: list[str] = []
    params: dict = {"scan_id": "showcase", "limit": 1000}
    for _page in range(20):
        response = shared_demo_estate_client.get("/v1/graph/attack-paths", headers=VIEWER, params=params)
        assert response.status_code == 200, response.text
        payload = response.json()
        ids.extend(row["exposure_path"]["id"] for row in payload["attack_paths"])
        cursor = payload["pagination"]["next_cursor"]
        if not cursor:
            break
        params = {"scan_id": "showcase", "limit": 1000, "cursor": cursor}
    assert len(ids) > 1000
    assert len(ids) == len(set(ids))


def _showcase_attack_paths(client: TestClient) -> list[dict]:
    rows: list[dict] = []
    params: dict = {"scan_id": "showcase", "limit": 1000}
    for _page in range(20):
        response = client.get("/v1/graph/attack-paths", headers=VIEWER, params=params)
        assert response.status_code == 200, response.text
        payload = response.json()
        rows.extend(payload["attack_paths"])
        cursor = payload["pagination"]["next_cursor"]
        if not cursor:
            return rows
        params = {"scan_id": "showcase", "limit": 1000, "cursor": cursor}
    raise AssertionError("attack-path queue did not finish within 20 pages")


def test_showcase_agents_reach_data_through_the_identity_they_assume(shared_demo_estate_client: TestClient) -> None:
    from agent_bom.api import stores
    from agent_bom.graph.types import EntityType

    graph = stores._get_graph_store().load_graph(scan_id="showcase")
    stored = {(edge.source, edge.target, edge.relationship.value) for edge in graph.edges}

    def entity(node_id: str) -> str:
        node = graph.nodes.get(node_id)
        return node.entity_type.value if node is not None else ""

    agent_to_data = [
        row
        for row in _showcase_attack_paths(shared_demo_estate_client)
        if entity(row["hops"][0]) == EntityType.AGENT.value and entity(row["hops"][-1]) == EntityType.DATA_STORE.value
    ]
    assert agent_to_data, "no agent-sourced path ends at a data store"
    assert any(row["edges"][0] == "assumes" for row in agent_to_data)
    for row in agent_to_data:
        hops = list(zip(row["hops"], row["hops"][1:], row["edges"]))
        assert hops and all(hop in stored for hop in hops), row["hops"]
        assert all(receipt.get("canonical_edge_id") for receipt in row["hop_evidence"]), row["hops"]
