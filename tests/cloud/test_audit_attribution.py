"""Regression tests for identity and outcome boundaries in cloud audit data."""

from dataclasses import replace

import pytest

from agent_bom.cloud.audit_trail import AuditEvent, _normalize_azure_event, aggregate_events, derive_behavioral_findings
from agent_bom.graph.asset_canonicalize import canonicalize_assets
from agent_bom.graph.cloud_audit_projection import add_cloud_audit_behavioral
from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.types import RelationshipType

ACCOUNT = "123456789012"
OTHER = "210987654321"
READ = AuditEvent("deploy", "GetSecretValue", "secretsmanager/db", "2026-06-24T10:00:00Z", region="us-east-1")


def test_order_independent_identity_and_region_buckets():
    base = replace(READ, principal_arn=f"arn:aws:iam::{ACCOUNT}:role/deploy", principal_type="Role")
    events = [
        base,
        base,
        replace(base, principal_arn=f"arn:aws:iam::{OTHER}:role/deploy"),
        replace(base, region="us-west-2"),
        replace(base, principal_type=""),
    ]
    records = aggregate_events(events)
    assert records == aggregate_events(reversed(events))
    assert sorted(r["count"] for r in records) == [1, 1, 1, 2]
    assert len({(f["principal_arn"], f["region"], f.get("principal_type")) for f in derive_behavioral_findings(records)}) == 4


def test_failed_reads_remain_attempts():
    records = aggregate_events([replace(READ, outcome="failure")] * 3)
    assert [f["kind"] for f in derive_behavioral_findings(records)] == ["repeated_access_failure"]


def test_mixed_reads_keep_separate_counts_and_times():
    failed = replace(READ, outcome="failure", time="2026-06-24T10:10:00Z")
    pending = replace(READ, outcome="accepted", time="2026-06-24T10:20:00Z")
    records = aggregate_events([READ, failed, failed, failed, pending, replace(pending, outcome="unknown")])
    row = records[0]
    assert [row[k] for k in ("count", "success_count", "failure_count", "accepted_count", "unknown_count")] == [6, 1, 3, 1, 1]
    failure, success = derive_behavioral_findings(records)
    assert (failure["failure_count"], failure["last_seen"]) == (3, failed.time)
    assert (success["observed_count"], success["last_seen"]) == (1, READ.time)
    graph = _project([(ACCOUNT, records)])
    (edge,) = (e for e in graph.edges if e.relationship == RelationshipType.ACCESSED)
    assert edge.evidence["success_count"] == 1
    assert edge.evidence["last_success"] == READ.time


@pytest.mark.parametrize("outcome", ["accepted", "unknown", "", "unrecognized"])
def test_missing_completion_is_not_success(outcome):
    assert not derive_behavioral_findings(aggregate_events([replace(READ, outcome=outcome)]))


@pytest.mark.parametrize(
    "status, expected", [("Started", "unknown"), ("Accepted", "accepted"), ("", "unknown"), ("Succeeded", "success"), ("Failed", "failure")]
)
def test_azure_completion_required(status, expected):
    event = _normalize_azure_event(
        {"caller": "deploy", "operation_name": {"value": "read"}, "resource_id": "vault", "status": {"value": status}}
    )
    assert event and event.outcome == expected


def _project(payloads):
    graph = UnifiedGraph()
    for account, rows in payloads:
        add_cloud_audit_behavioral(graph, {"status": "ok", "provider": "aws", "account": account, "behavioral_edges": rows}, "scan")
    canonicalize_assets(graph)
    return graph


def test_same_name_assets_keep_their_account_region_and_caller():
    rows = [(ACCOUNT, aggregate_events([READ, replace(READ, region="us-west-2")])), (OTHER, aggregate_events([READ]))]
    results = []
    for sequence in (rows, reversed(rows)):
        graph = _project(sequence)
        access = [e for e in graph.edges if e.relationship == RelationshipType.ACCESSED]
        assert len({e.target for e in access}) == 3
        assert len({e.source for e in access}) == 2
        assert all(graph.nodes[e.source].attributes["account_id"] == graph.nodes[e.target].attributes["account_id"] for e in access)
        results.append({(e.source, e.target, graph.nodes[e.target].attributes["region"]) for e in access})
    assert results[0] == results[1]


def test_shared_edge_retains_action_specific_outcomes():
    from agent_bom.graph.runtime_receipts import runtime_records

    failed = replace(READ, action="GetResourcePolicy", outcome="failure")
    graph = _project([(ACCOUNT, aggregate_events([READ, failed]))])
    (edge,) = (e for e in graph.edges if e.relationship == RelationshipType.ACCESSED)
    assert {(row["action"], row["success_count"], row["failure_count"]) for row in runtime_records(edge.evidence)} == {
        (READ.action, 1, 0),
        (failed.action, 0, 1),
    }


def test_event_region_survives_missing_aws_identity():
    from agent_bom.cloud.audit_trail_aws import aws_event_identity

    assert aws_event_identity({"CloudTrailEvent": '{"awsRegion":"us-west-2"}'}) == {"region": "us-west-2"}


def test_foreign_role_is_not_owned_by_the_observing_account():
    role = replace(READ, principal_arn=f"arn:aws:iam::{OTHER}:role/deploy")
    graph = _project([(ACCOUNT, aggregate_events([role]))])
    (edge,) = (e for e in graph.edges if e.relationship == RelationshipType.ACCESSED)
    assert graph.nodes[edge.source].attributes["account_id"] == OTHER
    assert not any(e.relationship == RelationshipType.OWNS and e.target == edge.source for e in graph.edges)


@pytest.mark.parametrize(
    "resource,owner",
    [
        (f"arn:aws:secretsmanager:us-west-2:{OTHER}:secret:orders", OTHER),
        ("arn:aws:s3:::sample-bucket", None),
        (f"arn:aws:secretsmanager:us-west-2:{ACCOUNT}:secret:orders", ACCOUNT),
    ],
)
def test_observing_account_cannot_claim_foreign_or_unscoped_arn(resource, owner):
    graph = _project([(ACCOUNT, aggregate_events([replace(READ, resource=resource)]))])
    (edge,) = (e for e in graph.edges if e.relationship == RelationshipType.ACCESSED)
    attrs = graph.nodes[edge.target].attributes
    assert attrs.get("account_id") == owner
    if owner:
        assert attrs["region"] == "us-west-2"
    assert edge.evidence["observer_account_id"] == ACCOUNT
    assert edge.evidence["observer_region"] == READ.region
    hierarchy = {e.relationship for e in graph.edges if e.target == edge.target}
    ownership = {RelationshipType.OWNS, RelationshipType.CONTAINS}
    assert hierarchy & ownership == (ownership if owner == ACCOUNT else set())
