"""Versioned managed-agent request evidence response."""

from typing import Literal

from pydantic import Field

from agent_bom.api.read_models._base import ReadModel


class BehaviourPagination(ReadModel):
    limit: int
    offset: int
    total: int
    has_more: bool


class BehaviourObservation(ReadModel):
    id: str
    upstream_id: str
    upstream_name: str
    tool: str
    destination: str
    profile_id: str
    profile_revision: int
    credential_reference: str
    credential_required: bool
    decision: Literal["allow", "deny", "quarantine"]
    first_seen: str
    last_seen: str


class BehaviourAlert(ReadModel):
    type: Literal["novel_upstream", "credential_outside_binding"]
    upstream_id: str
    profile_id: str
    profile_revision: int
    credential_reference: str | None = None


class BehaviourGraphNode(ReadModel):
    id: str
    type: Literal["managed_identity", "upstream"]
    label: str
    destination: str | None = None


class BehaviourGraphEdge(ReadModel):
    id: str
    source: str
    target: str
    type: Literal["observed_request"]
    evidence_type: Literal["observed"]
    source_kind: Literal["gateway_policy_decision"]
    tool: str
    decision: Literal["allow", "deny", "quarantine"]
    execution_status: Literal["not_verified"]
    first_seen: str
    last_seen: str
    observation_id: str


class BehaviourGraph(ReadModel):
    nodes: list[BehaviourGraphNode]
    edges: list[BehaviourGraphEdge]
    truncated: bool
    page_only: bool


class BehaviourProfileResponse(ReadModel):
    schema_version: Literal["runtime.behaviour.profile.v1"]
    tenant_id: str
    identity_id: str
    issuer: str
    status: Literal["unobserved", "observed", "incomplete"]
    observations: list[BehaviourObservation] = Field(default_factory=list)
    alerts: list[BehaviourAlert] = Field(default_factory=list)
    truncated: bool
    durable: bool
    pagination: BehaviourPagination
    graph: BehaviourGraph
