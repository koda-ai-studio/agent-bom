"""Resolve only instance profiles observed by EC2, in one global IAM listing."""

from __future__ import annotations

from typing import Any

from ._base import _dedupe_inventory_items, _ServiceGroups, record_discovery_failure


def attach_instance_profiles(
    session: Any, resources: dict[str, list[dict[str, Any]]], warnings: list[str], missing: list[dict[str, str]]
) -> None:
    wanted = {
        p for row in resources.get("instances", []) if isinstance(p := row.get("iam_instance_profile"), str) and ":instance-profile/" in p
    }
    if not wanted:
        return
    by_profile: dict[str, str] = {}
    try:
        pages = session.client("iam").get_paginator("list_instance_profiles").paginate()
        for page in pages:
            for profile in page["InstanceProfiles"]:
                arn = profile["Arn"]
                if arn not in wanted:
                    continue
                roles = profile.get("Roles") or []
                role = roles[0].get("Arn") if len(roles) == 1 else None
                prefix = arn.split(":instance-profile/", 1)[0] + ":role/"
                if not isinstance(role, str) or not role.startswith(prefix) or by_profile.get(arn, role) != role:
                    role = ""
                by_profile[arn] = role
    except Exception as exc:
        # A later page could contradict an earlier association. Publish none.
        record_discovery_failure(
            exc=exc,
            resource_type="IAM instance profiles",
            permission="iam:ListInstanceProfiles",
            cloud="aws",
            warnings=warnings,
            missing=missing,
        )
        return
    index = {r["arn"]: r for r in resources.get("roles", []) if r.get("arn")}
    unresolved = len(wanted)
    for profile, role_arn in sorted(by_profile.items()):
        if role_arn in index:
            index[role_arn].setdefault("instance_profile_arns", []).append(profile)
            unresolved -= 1
    if unresolved:
        warnings.append(f"Could not verify role membership for {unresolved} EC2 instance profile(s). Check IAM and refresh inventory.")


def complete_global_inventory(
    session: Any,
    resources: dict[str, list[dict[str, Any]]],
    groups: _ServiceGroups,
    global_payload: dict[str, Any],
    warnings: list[str],
    missing: list[dict[str, str]],
) -> None:
    """Join global IAM once after all regional EC2 pages have been collected."""
    for key in ("buckets", "roles", "users", "groups"):
        resources[key] = _dedupe_inventory_items(global_payload.get(key, []) or [], "arn")

    if groups.iam and groups.ec2:
        attach_instance_profiles(session, resources, warnings, missing)
