"""Tenant-scoped investigation of gateway submissions. Containment requires an explicit admin request."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any, Literal, cast

import anyio
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from agent_bom.ai_components import providers
from agent_bom.ai_components.ai_policy import control_plane_decision, control_plane_model
from agent_bom.ai_components.call_audit import ai_call_scope
from agent_bom.ai_components.call_state import _AI_RUN_ID, AICallBudget, EnrichmentTask
from agent_bom.api import audit_log, compliance_hub_store, scan_finding_read
from agent_bom.api.ai_call_sink import ensure_ai_call_sink
from agent_bom.api.ai_explain_limits import consume_explain_allowance
from agent_bom.api.audit_log import log_action
from agent_bom.api.gateway_activity_store import (
    GatewayActivityCursorError,
    GatewayActivityCursorExpiredError,
    GatewayActivityRecord,
    get_gateway_activity_store,
)
from agent_bom.api.routes import fleet as fleet_routes
from agent_bom.api.stores import _get_fleet_store, _get_policy_store
from agent_bom.api.tenancy import require_request_tenant_id
from agent_bom.backpressure import BackpressureRejectedError, adaptive_backpressure
from agent_bom.finding_scope import safe_finding_response_payload
from agent_bom.gateway import evaluate_gateway_policy_bundle
from agent_bom.rbac import require_authenticated_permission

router = APIRouter(prefix="/gateway/defender", tags=["gateway"])
_READ = cast(Any, require_authenticated_permission("read"))
_ADMIN = cast(Any, require_authenticated_permission("policy_write"))


class DefenderWindow(BaseModel):
    tenant_id: str
    events: list[GatewayActivityRecord]
    older_than: int | None
    retention_floor: int
    latest: int
    ai_enabled: bool


class DefenderSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ordinal: int = Field(strict=True, ge=1, le=2**53 - 1)
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")


class DefenderContain(DefenderSelection):
    agent_id: str = Field(min_length=1, max_length=512)
    updated_at: str = Field(min_length=1, max_length=100)


class DefenderRetest(BaseModel):
    tenant_id: str
    event_id: str
    agent_id: str
    tool: str
    checked_at: str
    outcome: Literal["unmatched", "not_quarantined", "inconclusive", "policy_verified"]
    policy_id: str | None = None
    target_denied: bool | None = None
    control_allowed: bool | None = None


class DefenderPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order: list[Literal["identity", "policy", "activity"]] = Field(min_length=3, max_length=3)


def _read(tenant: str, before: int | None, limit: int) -> tuple[list[dict[str, Any]], int, int]:
    store = get_gateway_activity_store()
    try:
        bounds = store.list_activity(tenant, limit=1)
        floor, latest = bounds.retention_floor_ordinal, bounds.latest_ordinal
        end = latest if before is None else before - 1
        if before is not None and (end < floor or end > latest):
            raise HTTPException(409, "Activity window changed. Refresh before continuing.")
        if end < floor:
            return [], floor, latest
        start = max(floor, end - limit + 1)
        page = store.list_activity(tenant, cursor=store.encode_cursor(tenant, start - 1), limit=end - start + 1)
        if page.tenant_id != tenant or any(r["tenant_id"] != tenant for r in page.events):
            raise HTTPException(409, "Activity scope changed.")
        return [r for r in reversed(page.events) if start <= r["ingest_ordinal"] <= end], floor, latest
    except (GatewayActivityCursorError, GatewayActivityCursorExpiredError) as exc:
        raise HTTPException(409, "Activity expired. Refresh before continuing.") from exc


@router.get("", dependencies=[_READ])
def defender_window(
    request: Request, before: int | None = Query(None, ge=1, le=2**53 - 1), limit: int = Query(100, ge=1, le=200)
) -> DefenderWindow:
    """Newest first, with an exclusive upper bound for stable older pages."""
    tenant = require_request_tenant_id(request)
    rows, floor, latest = _read(tenant, before, limit)
    oldest = rows[-1]["ingest_ordinal"] if rows else floor
    return DefenderWindow.model_validate(
        dict(
            tenant_id=tenant,
            events=rows,
            older_than=oldest if oldest > floor else None,
            retention_floor=floor,
            latest=latest,
            ai_enabled=control_plane_decision(tenant).enabled and bool(control_plane_model("")),
        )
    )


def _selected(tenant: str, body: DefenderSelection) -> dict[str, Any]:
    rows, _, _ = _read(tenant, body.ordinal + 1, 1)
    if not rows or rows[0]["event_digest"] != body.digest or rows[0]["ingest_ordinal"] != body.ordinal:
        raise HTTPException(409, "Evidence changed. Refresh before continuing.")
    return rows[0]


@router.post("/contain", dependencies=[_ADMIN])
def contain(request: Request, body: DefenderContain) -> dict[str, bool]:
    """Require a reviewed, current fleet ID. An asserted event alone cannot authorize a change."""
    tenant = require_request_tenant_id(request)
    row = _selected(tenant, body)
    if row["development_mode"] or row["event_type"].endswith(".dev_bypass") or row["agent_id"] != body.agent_id:
        raise HTTPException(409, "Review the gateway identity before continuing.")
    agent = _get_fleet_store().get(body.agent_id, tenant_id=tenant)
    if (
        not agent
        or agent.tenant_id != tenant
        or agent.agent_id != body.agent_id
        or agent.updated_at != body.updated_at
        or agent.lifecycle_state.value == "decommissioned"
    ):
        raise HTTPException(409, "Fleet record changed or unavailable. Refresh before continuing.")
    log_action(
        "gateway.defender_quarantine_requested",
        actor=getattr(request.state, "api_key_name", "") or "operator",
        tenant_id=tenant,
        resource=f"gateway-activity/{body.ordinal}",
        event_digest=body.digest,
    )
    try:
        if agent.lifecycle_state.value == "quarantined":
            # A failed policy write leaves the fleet block in force. Only a fresh
            # review may repair that binding, never a replay of the old request.
            if _probe(tenant, row).outcome == "policy_verified":
                raise HTTPException(409, "Quarantine already verified.")
            current = _get_fleet_store().get(body.agent_id, tenant_id=tenant)
            if (
                not current
                or current.tenant_id != tenant
                or current.agent_id != body.agent_id
                or current.updated_at != body.updated_at
                or current.lifecycle_state.value != "quarantined"
            ):
                raise HTTPException(409, "Fleet revision changed. Review the current record.")
            fleet_routes._install_quarantine_policy(
                current, tenant_id=tenant, actor=getattr(request.state, "api_key_name", "") or "operator"
            )
        else:
            fleet_routes.apply_quarantine(request, agent.agent_id, reviewed_at=body.updated_at)
    except HTTPException:
        raise
    except Exception as exc:  # broad-except: a store may have committed before reporting failure
        raise HTTPException(503, "Containment unconfirmed. Refresh the fleet record, review it and retry.") from exc
    return {"retest_required": True}


def _probe(tenant: str, row: dict[str, Any]) -> DefenderRetest:
    agent_id = row["agent_id"]
    result = DefenderRetest(
        tenant_id=tenant,
        agent_id=agent_id,
        event_id=row["event_id"],
        tool=row["tool"],
        checked_at=datetime.now(timezone.utc).isoformat(),
        outcome="inconclusive",
    )
    fleet = _get_fleet_store()
    agent = fleet.get(agent_id, tenant_id=tenant)
    if agent is None or agent.tenant_id != tenant or agent.agent_id != agent_id:
        result.outcome = "unmatched"
        return result
    policy_id = fleet_routes._quarantine_policy_id(tenant, agent_id)
    policy = _get_policy_store().get_policy(policy_id, tenant_id=tenant)
    if agent.lifecycle_state.value != "quarantined":
        if not policy or not policy.enabled:
            result.outcome = "not_quarantined"
        return result
    if not policy or policy.tenant_id != tenant or policy.policy_id != policy_id or not policy.enabled or policy.mode.value != "enforce":
        return result
    result.policy_id = policy_id
    if (
        policy.bound_agents != [agent_id]
        or policy.bound_environments
        or policy.bound_agent_types
        or len(policy.rules) != 1
        or policy.rules[0].model_dump(exclude_defaults=True, exclude={"id", "description"}) != {"block_tools": ["*"]}
    ):
        return result
    # Evaluate this policy only with empty arguments. Never replay a real tool call.
    result.target_denied = not evaluate_gateway_policy_bundle([policy], agent_id, result.tool, {})[0]
    result.control_allowed = evaluate_gateway_policy_bundle([policy], agent_id + "-control", result.tool, {})[0]
    if result.target_denied and result.control_allowed:
        result.outcome = "policy_verified"
    return result


@router.post("/retest", dependencies=[_ADMIN])
def retest(request: Request, body: DefenderSelection) -> DefenderRetest:
    """Check current fleet state and isolated policy behavior, never upstream or cloud access."""
    tenant = require_request_tenant_id(request)
    result = _probe(tenant, _selected(tenant, body))
    log_action(
        "gateway.defender_retest",
        actor=getattr(request.state, "api_key_name", "") or "operator",
        tenant_id=tenant,
        resource=f"gateway-activity/{body.ordinal}",
        event_digest=body.digest,
        outcome=result.outcome,
        policy_id=result.policy_id,
    )
    return result


def _prioritize(tenant: str, actor: str, row: dict[str, Any], model: str) -> DefenderPlan:
    # Only fixed vocabulary and booleans cross the model boundary.
    facts = dict(
        denied=row["decision"] == "deny",
        warning=row["event_type"].endswith(".warned"),
        redaction=row["event_type"].endswith("redacted"),
        development=row["development_mode"],
        has_identity=bool(row["identity_id"]),
        has_policy=bool(row["policy_ids"] or row["policy_id"]),
    )
    prompt = (
        'Prioritize SOC review of this single gateway decision. Return JSON with key "order" containing '
        "identity, policy and activity once each, most urgent first. " + json.dumps(facts)
    )
    token = _AI_RUN_ID.set(f"defender:{tenant}:{row['event_digest']}")
    try:
        with ai_call_scope(tenant_id=tenant, actor=actor, audit_required=True):
            response = asyncio.run(
                providers._call_llm(prompt, model, max_tokens=96, task=EnrichmentTask.TRIAGE, budget=AICallBudget(max_calls=1))
            )
        plan = DefenderPlan.model_validate_json(response or "")
        if len(set(plan.order)) != 3:
            raise ValueError("Incomplete review order")
        return plan
    finally:
        _AI_RUN_ID.reset(token)


@router.post("/brief", dependencies=[_ADMIN])
async def prioritize(request: Request, body: DefenderSelection) -> DefenderPlan:
    """Optionally order three read-only checks. No model text or actions are accepted."""
    tenant = require_request_tenant_id(request)
    model = control_plane_model("")
    if not control_plane_decision(tenant).enabled or not model:
        raise HTTPException(409, "AI review is off.")
    actor = getattr(request.state, "api_key_name", "") or "operator"
    try:
        async with adaptive_backpressure("ai_explain"):
            row = await anyio.to_thread.run_sync(_selected, tenant, body)
            if await anyio.to_thread.run_sync(consume_explain_allowance, tenant):
                raise HTTPException(429, "AI review limit reached.")
            ensure_ai_call_sink()
            return await anyio.to_thread.run_sync(_prioritize, tenant, actor, row, model)
    except HTTPException:
        raise
    except BackpressureRejectedError as exc:
        raise HTTPException(429, "AI review is busy.") from exc
    except Exception as exc:
        raise HTTPException(503, "AI review unavailable. Use the standard review order.") from exc


_CASE = "gateway.defender_case"


class DefenderCaseSelection(DefenderSelection):
    finding_id: str = Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f]+$")


class DefenderCase(BaseModel):
    id: str
    captured_at: str
    finding_id: str
    ordinal: int
    record_hash: str
    event_id: str
    agent_id: str
    tool: str
    decision: str
    outcome: str
    policy_id: str | None = None
    severity: str | None = None
    source_id: str | None = None
    resolved_by_scan_id: str | None = None


class DefenderCases(BaseModel):
    tenant_id: str
    durable: bool
    records: list[DefenderCase]
    more: bool


def _case_bulk_rows(tenant: str) -> Iterator[dict[str, Any]]:

    hub = compliance_hub_store.get_compliance_hub_store()
    offset = 0
    while True:
        rows, _ = hub.list_page(tenant, limit=500, offset=offset, sort="ordinal", origin="bulk_ingest", include_total=False)
        yield from rows
        if len(rows) < 500:
            return
        offset += len(rows)


def _case_finding(tenant: str, key: str) -> tuple[dict[str, Any], str | None]:
    """Require one occurrence. Only the scan lifecycle can attest resolution."""
    match = None
    resolving_scan = None
    for trusted, rows in (
        (True, scan_finding_read.iter_tenant_scan_spine_findings(tenant, status="all", sanitize=False, finding_key=key)),
        (False, _case_bulk_rows(tenant)),
    ):
        for row in rows:
            if key not in (row.get("finding_id"), row.get("id")):
                continue
            if match is not None:
                raise HTTPException(409, "Finding identifier matches multiple records.")
            match = safe_finding_response_payload(row)
            if trusted and row.get("status") == "resolved" and row.get("resolved_at"):
                resolving_scan = match.get("resolved_by_scan_id")
    if match is None:
        raise HTTPException(404, "Finding record unavailable in this tenant.")
    return match, resolving_scan


@router.post("/cases", dependencies=[_ADMIN])
def save_case(request: Request, body: DefenderCaseSelection) -> DefenderRetest:
    """Record an analyst association and a fresh isolated check. Never change the finding or live policy."""
    tenant = require_request_tenant_id(request)
    row = _selected(tenant, body)
    finding, resolving_scan = _case_finding(tenant, body.finding_id)
    result = _probe(tenant, row)
    log_action(
        _CASE,
        actor=getattr(request.state, "api_key_name", "") or "operator",
        tenant_id=tenant,
        resource=f"gateway-activity/{body.ordinal}",
        ordinal=body.ordinal,
        record_hash=body.digest,
        finding_id=body.finding_id,
        severity=finding.get("severity"),
        scan_id=resolving_scan,
        source_id=row["source_id"],
        decision=row["decision"],
        agent_id=result.agent_id,
        event_id=result.event_id,
        tool=result.tool,
        outcome=result.outcome,
        policy_id=result.policy_id,
    )
    return result


@router.get("/cases", dependencies=[_ADMIN])
def case_history(request: Request, offset: int = Query(0, ge=0, le=2**31 - 1)) -> DefenderCases:
    """Tenant audit history. Each result is evidence at capture time only."""
    tenant = require_request_tenant_id(request)
    store = audit_log.get_audit_log()
    entries = store.list_entries(action=_CASE, tenant_id=tenant, offset=offset, limit=11)
    records = []
    for entry in entries[:10]:
        if entry.action != _CASE or entry.details.get("tenant_id") != tenant:
            raise HTTPException(409, "Case scope changed.")
        records.append(
            DefenderCase.model_validate(
                {**entry.details, "id": entry.entry_id, "captured_at": entry.timestamp, "resolved_by_scan_id": entry.details.get("scan_id")}
            )
        )
    return DefenderCases(
        tenant_id=tenant, durable=not isinstance(store, audit_log.InMemoryAuditLog), records=records, more=len(entries) > 10
    )
