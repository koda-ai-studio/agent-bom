"""Decision-capable, read-only Azure RBAC evidence collection.

The collector keeps provider I/O separate from authorization evaluation and
records a state for every required feed.  A missing permission, partial role
definition lookup, or collection cap is therefore evidence of uncertainty,
not an empty policy set.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Iterable

from agent_bom.cloud.authorization_evidence import EvidenceSourceState

from .aws_inventory import build_missing_permission
from .azure_errors import azure_read_errors, azure_read_status
from .collection_errors import CollectionError, CollectionStatus, collection_warning

_DEFAULT_MAX_RECORDS = int(os.environ.get("AGENT_BOM_AZURE_AUTHORIZATION_MAX_RECORDS", "50000") or "50000")


def _text(value: Any) -> str:
    return str(value or "").strip()


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    return sorted({_text(item) for item in value if _text(item)})


def _source(
    name: str,
    state: EvidenceSourceState,
    *,
    diagnostics: Iterable[str] = (),
    provenance: Iterable[str] = (),
) -> dict[str, Any]:
    return {
        "name": name,
        "state": state.value,
        "collection_status": state.value,
        "diagnostics": sorted({_text(item) for item in diagnostics if _text(item)}),
        "provenance": sorted({_text(item) for item in provenance if _text(item)}),
    }


def _assignment_record(assignment: Any, subscription_id: str) -> dict[str, Any] | None:
    principal_id = _text(getattr(assignment, "principal_id", None))
    scope = _text(getattr(assignment, "scope", None))
    role_definition_id = _text(getattr(assignment, "role_definition_id", None))
    if not principal_id or not scope or not role_definition_id:
        return None
    return {
        "id": _text(getattr(assignment, "id", None)),
        "name": _text(getattr(assignment, "name", None)),
        "principal_id": principal_id,
        "principal_type": _text(getattr(assignment, "principal_type", None)).lower(),
        "role_definition_id": role_definition_id,
        "role_name": "",
        "scope": scope,
        "condition": _text(getattr(assignment, "condition", None)) or None,
        "condition_version": _text(getattr(assignment, "condition_version", None)) or None,
        "delegated_managed_identity_resource_id": (_text(getattr(assignment, "delegated_managed_identity_resource_id", None)) or None),
        "account_id": subscription_id,
    }


def _permission_record(permission: Any) -> dict[str, Any]:
    return {
        "actions": _strings(getattr(permission, "actions", None)),
        "not_actions": _strings(getattr(permission, "not_actions", None)),
        "data_actions": _strings(getattr(permission, "data_actions", None)),
        "not_data_actions": _strings(getattr(permission, "not_data_actions", None)),
        "condition": _text(getattr(permission, "condition", None)) or None,
        "condition_version": _text(getattr(permission, "condition_version", None)) or None,
    }


def _role_record(role: Any, role_id: str) -> dict[str, Any]:
    return {
        "id": _text(getattr(role, "id", None)) or role_id,
        "role_name": _text(getattr(role, "role_name", None)),
        "role_type": _text(getattr(role, "role_type", None)),
        "assignable_scopes": _strings(getattr(role, "assignable_scopes", None)),
        "permissions": [_permission_record(permission) for permission in (getattr(role, "permissions", None) or [])],
        "completeness": EvidenceSourceState.COMPLETE.value,
    }


def _principal_records(values: Any) -> list[dict[str, str]]:
    principals: list[dict[str, str]] = []
    for value in values or []:
        principal_id = _text(getattr(value, "id", None))
        if principal_id:
            principals.append({"id": principal_id, "type": _text(getattr(value, "type", None)).lower()})
    return sorted(principals, key=lambda item: (item["id"].casefold(), item["type"]))


def _deny_record(assignment: Any) -> dict[str, Any] | None:
    scope = _text(getattr(assignment, "scope", None))
    principals = _principal_records(getattr(assignment, "principals", None))
    permissions = [_permission_record(permission) for permission in (getattr(assignment, "permissions", None) or [])]
    permissions = [item for item in permissions if item["actions"] or item["data_actions"]]
    if not scope or not principals or not permissions:
        return None
    return {
        "id": _text(getattr(assignment, "id", None)),
        "name": _text(getattr(assignment, "name", None)),
        "deny_assignment_name": _text(getattr(assignment, "deny_assignment_name", None)),
        "scope": scope,
        "principals": principals,
        "exclude_principals": _principal_records(getattr(assignment, "exclude_principals", None)),
        "permissions": permissions,
        "do_not_apply_to_child_scopes": bool(getattr(assignment, "do_not_apply_to_child_scopes", False)),
        "is_system_protected": bool(getattr(assignment, "is_system_protected", False)),
        "condition": _text(getattr(assignment, "condition", None)) or None,
        "condition_version": _text(getattr(assignment, "condition_version", None)) or None,
    }


@dataclass
class _Feed:
    name: str
    api_group: str
    method: str
    resource: str
    records: list[dict[str, Any]] = field(default_factory=list)
    state: EvidenceSourceState = EvidenceSourceState.COMPLETE
    diagnostics: list[str] = field(default_factory=list)
    failure: CollectionStatus | None = None
    dropped: int = 0

    def source(self) -> dict[str, Any]:
        result = _source(self.name, self.state, diagnostics=self.diagnostics, provenance=(f"azure.{self.api_group}.{self.method}",))
        if self.failure:
            result["collection_status"] = self.failure.value
        elif self.state is EvidenceSourceState.COMPLETE:
            result["collection_status"] = CollectionStatus.COMPLETE.value if self.records else CollectionStatus.EMPTY.value
        return result


@dataclass
class _ReadContext:
    warnings: list[str]
    missing: list[dict[str, str]] | None

    def failed(self, feed: _Feed, exc: Exception) -> None:
        status = azure_read_status(exc)
        resource = f"Azure {feed.resource}"
        if status is CollectionStatus.DENIED:
            permission = f"Microsoft.Authorization/{feed.api_group}/read"
            self.warnings.append(f"{resource}: role lacks {permission}. Assessment incomplete.")
            if self.missing is not None:
                self.missing.append(build_missing_permission(cloud="azure", permission=permission, resource_type=resource))
        else:
            self.warnings.append(collection_warning("azure", feed.name, CollectionError(status)))
        feed.diagnostics.append(status.value)
        if feed.failure is CollectionStatus.DENIED:
            return
        if status is CollectionStatus.DENIED:
            feed.state = EvidenceSourceState.ACCESS_DENIED
        elif feed.records or feed.name == "role_definitions":
            feed.state = EvidenceSourceState.PARTIAL
        else:
            feed.state = EvidenceSourceState.UNAVAILABLE
        if feed.failure is not CollectionStatus.THROTTLED or status is CollectionStatus.DENIED:
            feed.failure = status


def _read_assignments(
    feed: _Feed,
    read: Callable[[], Iterable[Any]],
    convert: Callable[[Any], dict[str, Any] | None],
    maximum: int,
    context: _ReadContext,
) -> None:
    try:
        for index, item in enumerate(read()):
            if index >= maximum:
                feed.state = EvidenceSourceState.TRUNCATED
                feed.diagnostics.append(f"collection capped at {maximum} records")
                break
            record = convert(item)
            if record is None:
                feed.dropped += 1
            else:
                feed.records.append(record)
    except azure_read_errors() as exc:
        context.failed(feed, exc)
    if feed.dropped:
        noun = "record" if feed.dropped == 1 else "records"
        feed.diagnostics.append(f"dropped {feed.dropped} malformed {feed.resource.removesuffix('s')} {noun}")
        if feed.state is EvidenceSourceState.COMPLETE:
            feed.state = EvidenceSourceState.PARTIAL


def _read_roles(client: Any, assignments: _Feed, context: _ReadContext) -> _Feed:
    roles = _Feed("role_definitions", "roleDefinitions", "getById", "role definition")
    roles.state = assignments.state
    roles.failure = assignments.failure
    if assignments.state is EvidenceSourceState.TRUNCATED:
        roles.diagnostics.append("role set is bounded by truncated assignments")
    elif assignments.failure:
        roles.diagnostics.append(f"role set incomplete because assignment read was {assignments.failure.value}")
    elif assignments.dropped:
        noun = "record was" if assignments.dropped == 1 else "records were"
        roles.diagnostics.append(f"role set incomplete because {assignments.dropped} malformed role assignment {noun} dropped")

    role_ids = sorted({item["role_definition_id"] for item in assignments.records}, key=str.casefold)
    for role_id in role_ids:
        try:
            roles.records.append(_role_record(client.role_definitions.get_by_id(role_id), role_id))
        except azure_read_errors() as exc:
            roles.diagnostics.append(f"unresolved role definition: {role_id}")
            context.failed(roles, exc)
    role_names = {item["id"].casefold(): item["role_name"] for item in roles.records}
    for assignment in assignments.records:
        assignment["role_name"] = role_names.get(assignment["role_definition_id"].casefold(), "")
    roles.records.sort(key=lambda item: item["id"].casefold())
    return roles


def collect_azure_authorization(
    credential: Any,
    subscription_id: str,
    *,
    client: Any = None,
    warnings: list[str],
    missing: list[dict[str, str]] | None = None,
    max_records: int | None = None,
) -> dict[str, Any]:
    """Collect Azure role assignments, complete role controls, and denies.

    ``max_records`` is applied independently to assignment and deny streams.
    One extra item is read to prove truncation; Azure SDK pageable iterators
    continue across all service pages until that bound is reached. A source's
    state gates evaluation. Its collection_status also distinguishes successful
    empty feeds from denied and throttled reads, including upstream limits on
    the set of role definitions requested.
    """
    maximum = _DEFAULT_MAX_RECORDS if max_records is None else max_records
    if maximum < 1:
        raise ValueError("max_records must be at least 1")

    observed_at = datetime.now(UTC).isoformat()
    if client is None:
        try:
            from azure.mgmt.authorization import AuthorizationManagementClient
        except ImportError:
            warnings.append("azure-mgmt-authorization not installed. Skipping Azure authorization evidence.")
            sources = [
                _source(name, EvidenceSourceState.SDK_MISSING, diagnostics=("azure-mgmt-authorization not installed",))
                for name in ("role_assignments", "role_definitions", "deny_assignments")
            ]
            return {
                "authorization_observed_at": observed_at,
                "role_assignments": [],
                "role_definitions": [],
                "deny_assignments": [],
                "authorization_sources": sources,
            }
        client = AuthorizationManagementClient(credential, subscription_id)

    context = _ReadContext(warnings, missing)
    assignments = _Feed("role_assignments", "roleAssignments", "listForSubscription", "role assignments")
    _read_assignments(
        assignments,
        lambda: client.role_assignments.list_for_subscription(),
        lambda item: _assignment_record(item, subscription_id),
        maximum,
        context,
    )
    roles = _read_roles(client, assignments, context)
    denies = _Feed("deny_assignments", "denyAssignments", "list", "deny assignments")
    _read_assignments(denies, lambda: client.deny_assignments.list(), _deny_record, maximum, context)
    return {
        "authorization_observed_at": observed_at,
        "role_assignments": sorted(assignments.records, key=lambda item: (item["id"], item["principal_id"])),
        "role_definitions": roles.records,
        "deny_assignments": sorted(denies.records, key=lambda item: (item["id"], item["scope"])),
        "authorization_sources": [assignments.source(), roles.source(), denies.source()],
    }


__all__ = ["collect_azure_authorization"]
