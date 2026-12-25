"""Configured roles survive incomplete evidence without implying reach."""

from copy import deepcopy

import pytest

from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.graph.builder import build_unified_graph_from_report
from tests.test_graph_authorization_evidence_integration import _azure_inventory, _gcp_inventory


def _links(graph):
    return [edge for edge in graph.edges if edge.relationship.value == "role_binding"]


@pytest.mark.parametrize("provider", ["gcp", "azure"])
def test_partial_role_inventory_retains_exact_scope_without_granting_access(provider, tmp_path):
    if provider == "gcp":
        inventory = _gcp_inventory(conditional=True)
        scope = inventory["allow_policies"][0]["resource"]
    else:
        inventory = _azure_inventory(role_state="partial")
        scope = inventory["role_assignments"][0]["scope"]
    graph = build_unified_graph_from_report({"cloud_inventory": inventory}, scan_id="partial", tenant_id="a")
    store = SQLiteGraphStore(str(tmp_path / "graph.db"))
    store.save_graph(graph)
    restored = store.load_graph(scan_id="partial", tenant_id="a")
    (binding,) = _links(restored)
    assert not binding.traversable
    assert not any(edge.relationship.value in ("can_access", "has_permission") for edge in restored.edges)
    (receipt,) = binding.evidence["grant_receipts"]
    assert receipt["scope"] == scope and receipt["conditional"] == (provider == "gcp")
    assert "request.time" not in str(receipt)
    assert binding.target not in restored.reachable_from(binding.source, max_depth=1, traversable_only=True)


def test_multiple_roles_and_same_named_azure_scopes_remain_distinct():
    inv = _azure_inventory(role_state="partial")
    first = inv["role_assignments"][0]
    first["scope"] = "/subscriptions/sub-1/resourceGroups/data"
    inv["role_assignments"].extend(
        [
            dict(first, id="second", role_definition_id="second-role", scope=first["scope"].upper() + "/"),
            dict(first, id="third", scope="/subscriptions/sub-2/resourceGroups/data"),
        ]
    )
    inv["role_assignments"].append(deepcopy(first))
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="roles", tenant_id="t")
    edges = _links(graph)
    assert len({edge.target for edge in edges}) == 2
    assert sorted(len(edge.evidence["grant_receipts"]) for edge in edges) == [1, 2]
    assert all(not edge.traversable for edge in edges)


def test_failed_collection_does_not_become_a_configured_grant():
    inv = _azure_inventory()
    inv["status"] = "failed"
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="failed", tenant_id="t")
    assert not _links(graph)


def test_stale_observations_are_not_fresh_at_build_time():
    inventory = _gcp_inventory()
    inventory["iam_observed_at"] = "2020-01-01T00:00:00+00:00"
    graph = build_unified_graph_from_report({"cloud_inventory": inventory}, scan_id="archived", tenant_id="t")
    (link,) = _links(graph)
    assert link.evidence["freshness"] == "stale"


def test_bulk_bindings_do_not_rescan_inventory_per_principal(monkeypatch):
    from agent_bom.graph import identity_nodes

    original = identity_nodes.principal_aliases
    reads = 0

    def counted(value):
        nonlocal reads
        reads += 1
        return original(value)

    monkeypatch.setattr(identity_nodes, "principal_aliases", counted)
    inv = _gcp_inventory()
    inv["allow_policies"][0]["bindings"][0]["members"] = [f"user:actor-{i}@example.invalid" for i in range(100)]
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="many", tenant_id="t")
    assert len(_links(graph)) == 100
    assert reads < 1000


def test_snapshot_clock_does_not_predate_a_just_collected_binding(monkeypatch):
    from datetime import datetime, timezone

    from agent_bom.graph import util

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 1, 12, 0, 0, 900000, tzinfo=timezone.utc)

    monkeypatch.setattr(util, "datetime", Clock)
    inv = _gcp_inventory()
    inv["iam_observed_at"] = "2026-12-01T12:00:00.800000+00:00"
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="now", tenant_id="t")
    (link,) = _links(graph)
    assert datetime.fromisoformat(link.valid_from) <= datetime.fromisoformat(graph.created_at)


@pytest.mark.parametrize("provider", ["gcp", "azure"])
def test_native_project_and_subscription_retain_their_account_scope(provider):
    inv = _gcp_inventory() if provider == "gcp" else _azure_inventory(role_state="partial")
    account = inv.pop("account_id")
    if provider == "gcp":
        inv["allow_policies"][0]["resource"] = "projects/" + account
    else:
        inv["role_assignments"][0]["scope"] = "/subscriptions/" + account
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="s", tenant_id="t")
    (edge,) = _links(graph)
    assert edge.target == f"account:{provider}:{account}"
    assert graph.nodes[edge.target].attributes["account_id"] == account


@pytest.mark.parametrize("state", ["stale", "unavailable", "access_denied"])
def test_unavailable_or_stale_assignment_source_is_not_an_active_binding(state):
    inv = _azure_inventory()
    inv["authorization_sources"][0]["state"] = state
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="s", tenant_id="t")
    assert not _links(graph)


def test_deny_only_policy_never_becomes_a_role_assignment():
    inv = _gcp_inventory()
    inv["allow_policies"] = []
    inv["deny_policies"] = [
        {
            "name": "policies/project/denypolicies/example",
            "attachment_point": "cloudresourcemanager.googleapis.com/projects/proj-1",
            "rules": [{"denied_principals": ["user:reader@example.invalid"], "denied_permissions": ["storage.googleapis.com/objects.get"]}],
        }
    ]
    graph = build_unified_graph_from_report({"cloud_inventory": inv}, scan_id="s", tenant_id="t")
    assert not _links(graph)
