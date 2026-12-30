"""Broad policy summaries alone cannot establish access to any one asset."""

import pytest

from agent_bom.graph.builder import build_unified_graph_from_report
from agent_bom.graph.types import RelationshipType as R


@pytest.mark.parametrize(("collection", "kind"), [("roles", "role"), ("users", "user"), ("groups", "group")])
@pytest.mark.parametrize("level", ["admin", "write"])
def test_privilege_summary_preserves_attachment_without_granting_every_resource(collection, kind, level):
    account = "123456789012"
    prefix = f"arn:aws:iam::{account}:"
    principal = {
        "name": "batch",
        "arn": prefix + kind + "/batch",
        "principal_type": kind,
        "privilege_level": level,
        "policies": [
            {
                "policy_id": prefix + "policy/scoped",
                "policy_name": "scoped",
                "privilege_level": level,
                "policy_document": {"Statement": [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::elsewhere/*"}]},
            }
        ],
    }
    inventory = {
        "account_id": account,
        "provider": "aws",
        "region": "us-east-1",
        "status": "ok",
        collection: [principal],
        "buckets": [{"name": f"unrelated-{i}"} for i in range(12)],
    }
    graph = build_unified_graph_from_report({"cloud_inventory": inventory})
    source = f"{kind}:aws:{principal['arn']}"
    status = graph.stats()["analysis_status"]["effective_permissions"]
    assert status["status"] == "limited"
    assert "aws_resource_grants_unverified" in status["reason_codes"]
    assert status["observed"]["aws_principals_without_resource_grants"] == 1
    assert graph.nodes[source].attributes["privilege_level"] == level
    assert "cloud_resource:aws:s3:bucket:unrelated-11" in graph.nodes
    assert any(e.source == source and e.relationship == R.ATTACHED for e in graph.edges)
    assert not [e for e in graph.edges if e.source == source and e.relationship in {R.CAN_ACCESS, R.HAS_PERMISSION}]


def test_foreign_iam_principals_are_not_members_of_collecting_account():
    local, foreign = "123456789012", "111122223333"
    role = f"arn:aws:iam::{local}:role/batch"
    group = f"arn:aws:iam::{foreign}:group/batch"
    graph = build_unified_graph_from_report(
        {"cloud_inventory": {"provider": "aws", "account_id": local, "status": "ok", "roles": [{"arn": role}], "groups": [{"arn": group}]}}
    )
    membership = {(e.source, e.target) for e in graph.edges if e.relationship == R.MEMBER_OF}
    assert membership == {(f"role:aws:{role}", f"account:aws:{local}")}
    assert graph.nodes[f"role:aws:{role}"].attributes["account_id"] == local
    assert graph.nodes[f"group:aws:{group}"].attributes["account_id"] == foreign


def test_inventory_without_aws_grant_gaps_keeps_existing_receipt():
    graph = build_unified_graph_from_report({"cloud_inventory": {"provider": "gcp", "project_id": "demo", "status": "ok"}})
    receipt = graph.stats()["analysis_status"]["effective_permissions"]
    assert "aws_resource_grants_unverified" not in receipt["reason_codes"]
    assert "aws_principals_without_resource_grants" not in receipt["observed"]
