"""The connected-scale qualification fixture is connected, contract-valid and deterministic."""

from __future__ import annotations

from collections import Counter, deque

import pytest

from agent_bom.graph.relationship_contract import audit_graph_contract
from scripts.connected_scale_api import quantiles
from scripts.connected_scale_estate import HOT_PACKAGES, EstateShape, build_connected_estate
from scripts.run_connected_scale_qualification import _shape, traversal_requests


@pytest.fixture(scope="module")
def estate():
    return build_connected_estate(5_000)


def test_every_edge_passes_the_relationship_contract(estate) -> None:
    graph, _marks = estate
    audit = audit_graph_contract(graph, record=False)
    assert audit["edges_checked"] == len(graph.edges)
    assert audit["violations"] == {}


def test_shape_matches_the_documented_shares(estate) -> None:
    graph, _marks = estate
    shape = EstateShape.for_nodes(5_000)
    types = Counter(str(getattr(node.entity_type, "value", node.entity_type)) for node in graph.nodes.values())
    assert types["agent"] == shape.agents
    assert types["server"] == shape.servers
    assert types["vulnerability"] == shape.cves
    assert types["package"] == shape.packages
    assert types["container"] == shape.workloads + shape.images
    assert 4_900 <= len(graph.nodes) <= 5_200


def test_most_of_the_estate_hangs_off_the_org(estate) -> None:
    graph, marks = estate
    out: dict[str, list[str]] = {}
    for edge in graph.edges:
        out.setdefault(edge.source, []).append(edge.target)
    seen, queue = {marks.org}, deque([marks.org])
    while queue:
        for target in out.get(queue.popleft(), []):
            if target not in seen:
                seen.add(target)
                queue.append(target)
    # Only long-tail packages no image or server ships (and their CVEs) may float.
    assert len(seen) / len(graph.nodes) > 0.7
    for landmark in (marks.agent, marks.workload, marks.image, marks.vulnerable_hot_package, marks.hub_cve):
        assert landmark in seen


def test_hot_packages_are_high_in_degree_hubs(estate) -> None:
    graph, marks = estate
    indegree = Counter(edge.target for edge in graph.edges)
    hot = [indegree[node_id] for node_id in graph.nodes if node_id.startswith("pkg:") and int(node_id[13:20]) < HOT_PACKAGES]
    tail = [indegree[node_id] for node_id in graph.nodes if node_id.startswith("pkg:") and int(node_id[13:20]) >= HOT_PACKAGES]
    assert sum(hot) / len(hot) > 5 * (sum(tail) / len(tail))
    assert any(edge.source == marks.vulnerable_hot_package and edge.target == marks.hub_cve for edge in graph.edges)


def test_estate_is_deterministic() -> None:
    first, _ = build_connected_estate(2_000, seed=7)
    second, _ = build_connected_estate(2_000, seed=7)
    assert [(e.source, e.target) for e in first.edges] == [(e.source, e.target) for e in second.edges]


def test_too_small_an_estate_is_refused() -> None:
    with pytest.raises(ValueError):
        build_connected_estate(10)


def test_every_traversal_request_names_a_landmark(estate) -> None:
    _graph, marks = estate
    landmarks = set(marks.as_dict().values())
    for name, _method, _path, kwargs in traversal_requests(marks.as_dict()):
        values = {*kwargs.get("params", {}).values(), *kwargs.get("json", {}).get("roots", [])}
        if name not in {
            "rollup_top",
            "fix_first_view",
            "attack_paths_first_page",
            "attack_paths_deep_page",
            "search",
            "canvas_view",
            "graph_page",
        }:
            assert values & landmarks, name


def test_receipt_helpers_report_size_and_percentiles() -> None:
    assert _shape({"nodes": [1, 2], "edges": [], "total": 9, "truncated": True}) == {"nodes": 2, "total": 9, "truncated": True}
    assert _shape("x") == {}
    assert quantiles([]) == {"count": 0}
    stats = quantiles([0.001 * n for n in range(1, 101)])
    assert stats["count"] == 100 and stats["p50_ms"] == 50.5 and stats["max_ms"] == 100.0 and 94 <= stats["p95_ms"] <= 96
