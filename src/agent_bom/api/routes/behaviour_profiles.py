"""Authenticated, paginated behaviour evidence for exact managed identities."""

from typing import Any, cast

from fastapi import APIRouter, HTTPException, Query, Request

from agent_bom.api import behaviour_profile_store
from agent_bom.api.agent_identity_store import get_agent_identity_store
from agent_bom.api.read_models._base import documented
from agent_bom.api.read_models.behaviour_profiles import BehaviourProfileResponse
from agent_bom.api.tenancy import require_request_tenant_id
from agent_bom.rbac import require_authenticated_permission
from agent_bom.runtime.behaviour_profile.graph import profile_graph
from agent_bom.runtime.behaviour_profile.models import bounded
from agent_bom.security import sanitize_error

router = APIRouter(tags=["identity"])


@router.get(
    "/identities/{identity_id}/behaviour-profile",
    dependencies=[cast(Any, require_authenticated_permission("read"))],
    **documented(BehaviourProfileResponse),
)
def get_behaviour_profile(
    request: Request,
    identity_id: str,
    issuer: str = Query("agent-bom", min_length=1, max_length=512),
    limit: int = Query(100, ge=1, le=512),
    offset: int = Query(0, ge=0),
) -> dict:
    tenant = require_request_tenant_id(request)
    if get_agent_identity_store().get(identity_id, tenant_id=tenant) is None:
        raise HTTPException(status_code=404, detail="Agent identity not found")
    try:
        bounded(issuer)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid issuer scope") from exc
    try:
        store = behaviour_profile_store.get_behaviour_profile_store()
        profile = store.get(tenant, identity_id, issuer)
    except Exception as exc:  # broad-except: a persistence boundary must return unavailable rather than empty evidence
        raise HTTPException(status_code=503, detail=sanitize_error(exc, generic=True)) from exc
    total = len(profile["observations"])
    profile["observations"] = profile["observations"][offset : offset + limit]
    profile["pagination"] = {"limit": limit, "offset": offset, "total": total, "has_more": offset + limit < total}
    profile["durable"] = store.durable
    profile["graph"] = profile_graph(profile)
    profile["graph"]["page_only"] = offset > 0 or offset + limit < total
    return profile
