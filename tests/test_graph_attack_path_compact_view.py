"""``view=compact`` must carry exactly the information of the full queue page, in fewer bytes."""

from __future__ import annotations

import copy
import json

from agent_bom.api.routes.graph_routes.canvas_view import CANVAS_DROPPED_NODE_ATTRIBUTES, CANVAS_DROPPED_NODE_FIELDS, _canvas_node
from agent_bom.core.path_page_compact import compact_attack_path_page, expand_compact_attack_path_page
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.path_evidence import annotate_attack_path_evidence
from agent_bom.graph.types import EntityType, RelationshipType
from tests.test_graph_tenant_scope_and_bounds import api  # noqa: F401


def _shared_hop_graph(tenant: str) -> UnifiedGraph:
    graph = UnifiedGraph(tenant_id=tenant, scan_id="compact-scan", created_at="2026-11-28T00:00:00Z")
    agent, server = "agent:planner", "server:files"
    graph.add_node(UnifiedNode(id=agent, entity_type=EntityType.AGENT, label="planner"))
    graph.add_node(UnifiedNode(id=server, entity_type=EntityType.SERVER, label="files"))
    graph.add_edge(UnifiedEdge(source=agent, target=server, relationship=RelationshipType.USES))
    paths = []
    for index in range(4):
        target = f"data:store-{index}"
        graph.add_node(UnifiedNode(id=target, entity_type=EntityType.DATA_STORE, label=target))
        graph.add_edge(UnifiedEdge(source=server, target=target, relationship=RelationshipType.CAN_ACCESS))
        path = AttackPath(
            source=agent,
            target=target,
            hops=[agent, server, target],
            edges=["uses", "can_access"],
            composite_risk=60.0 - index,
            summary=f"planner reaches store {index}",
        )
        paths.append(annotate_attack_path_evidence(path, graph))
    graph.attack_paths = paths
    return graph


def test_compact_nodes_drop_only_the_canvas_view_fields(api):  # noqa: F811
    client, store, headers = api
    graph = _shared_hop_graph("tenant-a")
    graph.nodes["agent:planner"].attributes.update({"finding_ids_by_asset": {"pkg:a": ["f-1"]}, "tags": ["x"], "owner": "team"})
    store.save_graph(graph)
    params = {"scan_id": "compact-scan", "limit": 10, "view": "compact"}
    nodes = {node["id"]: node for node in client.get("/v1/graph/attack-paths", params=params, headers=headers["tenant-a"]).json()["nodes"]}
    planner = nodes["agent:planner"]
    assert not set(CANVAS_DROPPED_NODE_FIELDS) & set(planner)
    assert not set(CANVAS_DROPPED_NODE_ATTRIBUTES) & set(planner["attributes"])
    assert planner["attributes"]["owner"] == "team" and planner["label"] == "planner"


def _size(payload: dict) -> int:
    return len(json.dumps(payload, separators=(",", ":")))


def test_compact_page_expands_to_the_full_page_and_is_smaller(api):  # noqa: F811
    client, store, headers = api
    store.save_graph(_shared_hop_graph("tenant-a"))
    params = {"scan_id": "compact-scan", "limit": 10}
    full = client.get("/v1/graph/attack-paths", params=params, headers=headers["tenant-a"])
    compact = client.get("/v1/graph/attack-paths", params=params | {"view": "compact"}, headers=headers["tenant-a"])
    assert full.status_code == 200 and compact.status_code == 200, compact.text
    full_page, compact_page = full.json(), compact.json()

    assert len(full_page["attack_paths"]) == 4
    assert all(path.get("exposure_path") and path.get("hop_evidence") for path in full_page["attack_paths"])
    assert compact_page["view"] == "compact"
    for path in compact_page["attack_paths"]:
        assert "hop_evidence" not in path and "exposure_path" not in path
        assert all(isinstance(ref, int) for ref in path["hop_evidence_refs"])
        assert all(isinstance(ref, int) for ref in path["exposure_path_compact"]["hopRefs"])
    # Four paths share the agent and server hops and the agent->server receipt.
    assert len(compact_page["interned"]["entities"]) == 6
    assert _size(compact_page) < _size(full_page)

    expanded = expand_compact_attack_path_page(compact_page)
    assert "interned" not in expanded and "view" not in expanded
    assert {key: value for key, value in expanded.items() if key != "nodes"} == {
        key: value for key, value in full_page.items() if key != "nodes"
    }
    assert compact_page["interned"]["node_projection"] == "canvas"
    assert expanded["nodes"] == [_canvas_node(node) for node in full_page["nodes"]]


def test_full_view_is_the_default_and_unknown_views_are_rejected(api):  # noqa: F811
    client, store, headers = api
    store.save_graph(_shared_hop_graph("tenant-a"))
    params = {"scan_id": "compact-scan", "limit": 2}
    default = client.get("/v1/graph/attack-paths", params=params, headers=headers["tenant-a"]).json()
    explicit = client.get("/v1/graph/attack-paths", params=params | {"view": "full"}, headers=headers["tenant-a"]).json()
    assert "interned" not in default and "view" not in default
    assert default == explicit
    rejected = client.get("/v1/graph/attack-paths", params=params | {"view": "summary"}, headers=headers["tenant-a"])
    assert rejected.status_code == 422


def test_compact_keeps_exposure_fields_that_differ_from_the_path_record():
    hop = {"id": "a", "label": "A", "role": "agent"}
    receipt = {"source_node_id": "a", "target_node_id": "b", "relationship": "uses"}
    page = {
        "nodes": [],
        "attack_paths": [
            {
                "hops": ["a", "b"],
                "summary": "path summary",
                "reachability_basis": ["graph_path"],
                "finding_ids": ["f1"],
                "hop_evidence": [receipt],
                "exposure_path": {
                    "id": "x",
                    "source": hop,
                    "target": {"id": "b", "label": "B", "role": "server"},
                    "hops": [hop, {"id": "b", "label": "B", "role": "server"}],
                    "relationships": [{"id": "a->b", "source": "a", "target": "b"}],
                    "hopEvidence": [dict(receipt, runtime_outcome="unknown")],
                    "nodeIds": ["a", "b"],
                    "summary": "a different exposure summary",
                    "reachabilityBasis": ["graph_path"],
                    "findings": ["f1", "f2"],
                },
            },
            {"hops": ["c"], "exposure_path": None, "hop_evidence": []},
        ],
    }
    original = copy.deepcopy(page)
    compact = compact_attack_path_page(page)
    assert page == original, "compaction must not mutate its input"
    exposure = compact["attack_paths"][0]["exposure_path_compact"]
    assert exposure["summary"] == "a different exposure summary"
    assert exposure["findings"] == ["f1", "f2"]
    assert "nodeIds" not in exposure and "reachabilityBasis" not in exposure
    assert sorted(exposure["derived"]) == ["nodeIds", "reachabilityBasis"]
    assert expand_compact_attack_path_page(compact) == original


def test_compact_derives_edge_ids_interns_repeated_objects_and_extends_path_receipts():
    receipts = [
        {"source_node_id": "a", "target_node_id": "b", "relationship": "uses"},
        {"source_node_id": "b", "target_node_id": "c", "relationship": "depends_on"},
    ]
    ranking = {"order": ["severity"], "severity": "high", "reasons": ["Worst finding severity on the path: high."]}
    dimensions = {"reachability": {"status": "complete"}}

    def path(target: str) -> dict:
        return {
            "hops": ["a", "b", "c"],
            "edges": ["uses", "depends_on"],
            "hop_evidence": receipts,
            "ranking_factors": ranking,
            "exposure_path": {
                "id": target,
                "edgeIds": ["uses:a:b", "depends_on:b:c"],
                "hopEvidence": [dict(receipt, runtime_outcome="unknown") for receipt in receipts],
                "evidenceDimensions": dimensions,
                "provenance": {"source": "graph_attack_path"},
            },
        }

    page = {"attack_paths": [path("p1"), path("p2")]}
    original = copy.deepcopy(page)
    compact = compact_attack_path_page(page)
    first = compact["attack_paths"][0]
    exposure = first["exposure_path_compact"]
    assert "edgeIds" in exposure["derived"]
    assert "hopEvidenceRefs" not in exposure
    assert [compact["interned"]["objects"][ref] for ref in exposure["hopEvidenceExtraRefs"]] == [{"runtime_outcome": "unknown"}] * 2
    assert set(first["object_refs"]) == {"ranking_factors"}
    assert set(exposure["objectRefs"]) == {"evidenceDimensions", "provenance"}
    # One copy of each repeated object across both paths.
    assert len(compact["interned"]["objects"]) == 4
    assert len(compact["interned"]["hop_evidence"]) == 2
    assert expand_compact_attack_path_page(compact) == original


def test_receipts_that_do_not_extend_the_path_receipt_stay_interned_whole():
    page = {
        "attack_paths": [
            {
                "hops": ["a", "b"],
                "edges": ["uses"],
                "hop_evidence": [{"relationship": "uses", "confidence": 1.0}],
                "exposure_path": {"edgeIds": ["uses:a:z"], "hopEvidence": [{"relationship": "uses", "confidence": 0.5}]},
            }
        ]
    }
    compact = compact_attack_path_page(page)
    exposure = compact["attack_paths"][0]["exposure_path_compact"]
    assert exposure["edgeIds"] == ["uses:a:z"] and "edgeIds" not in exposure["derived"]
    assert "hopEvidenceRefs" in exposure and "hopEvidenceExtraRefs" not in exposure
    assert expand_compact_attack_path_page(compact) == page


def test_expanding_a_full_page_is_a_no_op():
    page = {"attack_paths": [{"hops": ["a"], "hop_evidence": [], "exposure_path": {"id": "x"}}]}
    assert expand_compact_attack_path_page(page) == page


def _edge(source: str, target: str, **extra: object) -> dict:
    return {
        "id": f"uses:{source}:{target}",
        "source": source,
        "target": target,
        "source_id": source,
        "target_id": target,
        "relationship": "uses",
        "evidence": {"reason": "estate_uses_server", "tier": "modeled_infrastructure"},
        "provenance": {"source": "demo-estate"},
        **extra,
    }


def test_compact_edges_drop_derivable_ids_and_intern_evidence():
    page = {"attack_paths": [], "edges": [_edge("a", "b"), _edge("b", "c")]}
    original = copy.deepcopy(page)
    compact = compact_attack_path_page(page)
    assert compact["interned"]["edge_derived"] == ["id", "source_id", "target_id"]
    for edge in compact["edges"]:
        assert not {"id", "source_id", "target_id", "evidence", "provenance"} & set(edge)
        assert set(edge["object_refs"]) == {"evidence", "provenance"}
    assert len(compact["interned"]["objects"]) == 2
    assert expand_compact_attack_path_page(compact) == original


def test_an_edge_field_is_derived_only_when_every_edge_matches():
    odd = _edge("b", "c", id="custom-id")
    page = {"attack_paths": [], "edges": [_edge("a", "b"), odd, {"source": "x", "target": "y", "relationship": "uses"}]}
    compact = compact_attack_path_page(page)
    assert compact["interned"]["edge_derived"] == []
    assert compact["edges"][1]["id"] == "custom-id"
    assert expand_compact_attack_path_page(compact) == page
