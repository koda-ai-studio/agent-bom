"""Persist only authenticated, canonical-profile gateway request observations."""

import asyncio
from datetime import datetime, timezone
from urllib.parse import urlsplit

from agent_bom.api import behaviour_profile_store
from agent_bom.api.gateway_relay_context import RelayContext, RelayRuntime, ToolDecision
from agent_bom.runtime.behaviour_profile.models import Observation, stable_id


async def record_behaviour(runtime: RelayRuntime, ctx: RelayContext, decision: ToolDecision) -> None:
    """Observe the policy verdict without treating a request as executed work."""
    if ctx.message.get("method") != "tools/call":
        return
    if not ctx.profile_id or not ctx.profile_identity_id or not ctx.profile_issuer:
        return
    upstream = ctx.upstream
    parsed = urlsplit(upstream.url)
    # Paths participate only in the opaque resource identity. Query strings,
    # headers, arguments and credential values never enter the stored profile.
    destination = f"{parsed.scheme}://{parsed.netloc}"
    credential_required = upstream.auth != "none" or bool(upstream.headers)
    try:
        observation = Observation(
            tenant_id=ctx.tenant_id,
            identity_id=ctx.profile_identity_id,
            issuer=ctx.profile_issuer,
            upstream_id=stable_id([ctx.tenant_id, upstream.account_id, upstream.name, destination, parsed.path]),
            upstream_name=upstream.name,
            tool=decision.tool_name,
            destination=destination,
            observed_at=datetime.now(timezone.utc).isoformat(),
            profile_id=ctx.profile_id,
            profile_revision=ctx.profile_revision,
            credential_reference=upstream.credential_reference if credential_required else "",
            credential_required=credential_required,
            allowed_credentials=ctx.profile_credential_references,
            decision="deny" if not decision.allowed else "quarantine" if decision.quarantine else "allow",
        )
        _, alerts = await asyncio.to_thread(_persist, observation)
    except Exception:  # broad-except: the persistence boundary must make a missing behaviour receipt explicit
        if runtime.runtime_profile_mode == "enforce":
            decision.deny("Behaviour evidence persistence unavailable", "runtime_profile")
        await runtime.audit(
            {
                "action": "gateway.behaviour_profile_unavailable",
                "tenant_id": ctx.tenant_id,
                "identity_id": ctx.profile_identity_id,
                "profile_id": ctx.profile_id,
            }
        )
        return
    if alerts:
        await runtime.audit(
            {
                "action": "gateway.behaviour_drift",
                "tenant_id": ctx.tenant_id,
                "identity_id": ctx.profile_identity_id,
                "issuer": ctx.profile_issuer,
                "profile_id": ctx.profile_id,
                "alerts": alerts,
            }
        )


def _persist(observation: Observation) -> tuple[dict, list[dict]]:
    return behaviour_profile_store.get_behaviour_profile_store().record(observation)
