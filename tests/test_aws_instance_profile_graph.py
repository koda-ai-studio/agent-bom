"""EC2 profile membership must be observed in IAM, never inferred from a name."""

from unittest.mock import Mock

import pytest

from agent_bom.cloud import aws_inventory as aws
from agent_bom.graph.builder import build_unified_graph_from_report
from agent_bom.graph.types import RelationshipType

ACCOUNT = "123456789012"
BASE = f"arn:aws:iam::{ACCOUNT}:"
PROFILE = BASE + "instance-profile/team/web"
ROLE = BASE + "role/service/reader"


def _inventory(profile=PROFILE):
    return {
        "provider": "aws",
        "status": "ok",
        "region": "us-east-1",
        "account_id": ACCOUNT,
        "instances": [{"instance_id": "i-example", "iam_instance_profile": profile}],
        "roles": [
            {"arn": ROLE, "name": "reader"},
            {"arn": BASE + "role/web", "name": "web"},
            {"arn": BASE + "role/service", "name": "service"},
        ],
    }


def _links(inv):
    graph = build_unified_graph_from_report({"cloud_inventory": inv})
    return [e for e in graph.edges if e.relationship == RelationshipType.ASSUMES]


def _session(monkeypatch, inv, pages):
    monkeypatch.setattr(aws, "_discover_ec2", lambda *a, **kw: (inv["instances"], []))
    monkeypatch.setattr(aws, "_discover_iam", lambda *a, **kw: (inv["roles"], [], []))
    session = Mock()
    paginator = session.client.return_value.get_paginator
    paginator.return_value.paginate.return_value = pages
    warnings = []
    found = aws._collect_inventory(
        session,
        inv["region"],
        aws._ServiceGroups(False, True, True, False, False, False),
        account_id=ACCOUNT,
        warnings=warnings,
        missing=[],
    )
    return {**inv, **found}, paginator, warnings


def _page(*roles):
    return {"InstanceProfiles": [{"Arn": PROFILE, "Roles": [{"Arn": arn} for arn in roles]}]}


def test_single_paginated_profile_lookup_and_recorded_direction(monkeypatch):
    inv, paginator, warnings = _session(monkeypatch, _inventory(), [{"InstanceProfiles": []}, _page(ROLE)])
    paginator.assert_called_once_with("list_instance_profiles")
    assert not warnings
    (link,) = _links(inv)
    assert link.target == "role:aws:" + ROLE
    assert link.source.endswith("/native/i-example")
    assert link.evidence["instance_profile_arn"] == PROFILE
    assert link.evidence["reason"] == "ec2_instance_profile"


def test_no_lookup_without_associated_profiles(monkeypatch):
    _, paginator, _ = _session(monkeypatch, _inventory(""), [])
    paginator.assert_not_called()


def test_incomplete_profile_listing_does_not_claim_access(monkeypatch):
    def broken():
        yield _page(ROLE)
        raise RuntimeError("connection interrupted")

    inv, _, warnings = _session(monkeypatch, _inventory(), broken())
    assert warnings and not _links(inv)


@pytest.mark.parametrize(
    "pages", [[], [_page(ROLE, BASE + "role/web")], [_page(ROLE), _page(BASE + "role/web")], [_page(BASE + "role/missing")]]
)
def test_unresolved_or_conflicting_profile_is_not_an_assumption(monkeypatch, pages):
    inv, _, warnings = _session(monkeypatch, _inventory(), pages)
    assert not _links(inv)
    assert warnings


def test_role_path_is_not_a_role_name():
    (link,) = _links(_inventory(ROLE))
    assert link.target == "role:aws:" + ROLE


def test_reject_cross_account_role_and_malformed_membership():
    foreign = ROLE.replace(ACCOUNT, "210987654321")
    assert not _links(_inventory(foreign.replace("service/", "")))
    inv = _inventory()
    inv["roles"][0].update(arn=foreign, instance_profile_arns=[PROFILE])
    assert not _links(inv)
    inv["roles"][0].update(arn=ROLE, instance_profile_arns=PROFILE)
    assert not _links(inv)
    inv["roles"][0]["instance_profile_arns"] = [PROFILE]
    inv["roles"][1]["instance_profile_arns"] = [PROFILE]
    assert not _links(inv)


def test_reused_ec2_ids_remain_regional():
    inv = _inventory()
    inv["roles"][0]["instance_profile_arns"] = [PROFILE]
    inv["instances"][0]["region"] = "us-east-1"
    inv["instances"].append({"region": "us-west-2", "instance_id": "i-example"})
    (link,) = _links(inv)
    assert "/us-east-1/" in link.source


def test_denied_profile_lookup_is_reported_without_invalidating_inventory():
    inv = _inventory()
    warnings, missing = [], []
    session = Mock()
    session.client.return_value.get_paginator.side_effect = RuntimeError("AccessDenied")
    aws.attach_instance_profiles(session, inv, warnings, missing)
    assert warnings and "iam:ListInstanceProfiles" in str(missing)
    assert not _links(inv)
