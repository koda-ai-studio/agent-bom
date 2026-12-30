"""One expensive actor cannot erase the entire graph or fabricate a partial witness."""

import pytest

from agent_bom.graph import effective_permissions as permissions
from agent_bom.graph.analysis import GraphAnalysisStatus
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType as T
from agent_bom.graph.types import RelationshipType as R


def _graph(reverse=False):
    graph = UnifiedGraph(scan_id="s", tenant_id="t")
    nodes = {"u": T.USER, "a": T.ROLE, "z": T.ROLE, "r": T.CLOUD_RESOURCE, "s": T.CLOUD_RESOURCE, "g": T.GROUP}
    edges = [("a", "s", R.CAN_ACCESS), ("a", "r", R.CAN_ACCESS), ("u", "a", R.ASSUMES), ("z", "r", R.CAN_ACCESS)]
    for key in reversed(nodes) if reverse else nodes:
        graph.add_node(UnifiedNode(id=key, entity_type=nodes[key], label=key))
    for a, b, rel in reversed(edges) if reverse else edges:
        graph.add_edge(UnifiedEdge(source=a, target=b, relationship=rel))
    return graph


@pytest.mark.parametrize(
    "limit,value,expected,reason",
    [
        ("_MAX_PRINCIPAL_VISITS", 2, {("a", "s"), ("a", "r"), ("z", "r")}, "permission_principal_work_limit"),
        ("_MAX_EDGE_VISITS", 3, {("a", "s"), ("a", "r")}, "permission_work_limit"),
        ("_MAX_DERIVED_EDGES", 3, {("a", "s"), ("a", "r"), ("z", "r")}, "permission_output_limit"),
    ],
)
def test_dense_limits_are_visible_atomic_and_order_independent(monkeypatch, limit, value, expected, reason):
    monkeypatch.setattr(permissions, limit, value)
    for reverse in (False, True):
        graph = _graph(reverse)
        result = permissions.apply_effective_permissions(graph)
        assert {(e.source, e.target) for e in graph.edges if e.relationship == R.HAS_PERMISSION} == expected
        # The edge list is withheld, but u reaches a role holding grants u lacks.
        assert result["privilege_escalations"] == 1
        assert graph.nodes["u"].attributes["can_escalate_privilege"] is True
        assert "at least one additional resource" in graph.interaction_risks[0].description
        status = GraphAnalysisStatus.from_dict(graph.stats()["analysis_status"]["effective_permissions"])
        assert status.status.value == "limited"
        assert reason in status.reason_codes
        assert status.observed["incomplete_principals"] > 0
        assert status.observed["edge_visits"] <= status.limits["max_edge_visits"]


def test_group_grant_is_already_available_even_if_role_reaches_it_too():
    graph = _graph()
    graph.add_edge(UnifiedEdge(source="u", target="g", relationship=R.MEMBER_OF))
    for resource in ("r", "s"):
        graph.add_edge(UnifiedEdge(source="g", target=resource, relationship=R.CAN_ACCESS))
    result = permissions.apply_effective_permissions(graph)
    assert result["privilege_escalations"] == 0
    assert not graph.nodes["u"].attributes.get("can_escalate_privilege")
    derived = [e for e in graph.edges if e.source == "u" and e.relationship == R.HAS_PERMISSION]
    assert len(derived) == 2
    for edge in derived:
        assert edge.evidence["access"] == "group"
        assert {p["access"] for p in edge.evidence["permission_derivation"]["paths"]} == {"group", "assume_chain"}


@pytest.mark.parametrize(
    "evidence",
    [
        {"decision": "explicit_deny"},
        {"blocked": True},
        {"freshness": "stale"},
        {"authorization_decisions": [{"decision": "implicit_deny"}]},
        {"runtime_outcome": "failed"},
    ],
)
def test_negative_or_stale_receipts_cannot_become_derived_grants(evidence):
    graph = _graph()
    source = next(e for e in graph.edges if e.source == "u")
    source.evidence.update(evidence)
    permissions.apply_effective_permissions(graph)
    assert not any(e.source == "u" and e.relationship == R.HAS_PERMISSION for e in graph.edges)
    assert not graph.nodes["u"].attributes.get("can_escalate_privilege")
    assert any(e.source == "a" and e.relationship == R.HAS_PERMISSION for e in graph.edges)


def test_wide_role_keeps_escalation_and_admin_target(monkeypatch):
    monkeypatch.setattr(permissions, "_MAX_PRINCIPAL_VISITS", 2)
    graph = _graph()
    graph.nodes["a"].label = "owner"
    permissions.apply_effective_permissions(graph)
    attributes = graph.nodes["u"].attributes
    assert attributes["can_escalate_privilege"] and attributes["escalates_to_admin"]
    assert [target["principal_id"] for target in attributes["admin_escalation_targets"]] == ["a"]
    assert not any(e.source == "u" and e.relationship == R.HAS_PERMISSION for e in graph.edges)


@pytest.mark.parametrize("holder", ["direct", "group"])
def test_limited_expansion_does_not_flag_access_already_held(monkeypatch, holder):
    monkeypatch.setattr(permissions, "_MAX_PRINCIPAL_VISITS", 2)
    graph = _graph()
    source = "u"
    if holder == "group":
        source = "g"
        graph.add_edge(UnifiedEdge(source="u", target="g", relationship=R.MEMBER_OF))
    for resource in ("r", "s"):
        graph.add_edge(UnifiedEdge(source=source, target=resource, relationship=R.CAN_ACCESS))
    result = permissions.apply_effective_permissions(graph)
    assert result["privilege_escalations"] == 0
    assert "can_escalate_privilege" not in graph.nodes["u"].attributes


def test_unfinished_role_walk_never_claims_escalation(monkeypatch):
    monkeypatch.setattr(permissions, "_MAX_PRINCIPAL_VISITS", 0)
    graph = _graph()
    assert permissions.apply_effective_permissions(graph)["privilege_escalations"] == 0
