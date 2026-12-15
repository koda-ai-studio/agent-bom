"""Warn and dev-bypass paths drop every field of an unresolved profile attribution together."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agent_bom.api import gateway_relay_profile


def _ctx() -> SimpleNamespace:
    return SimpleNamespace(
        profile_id="client-profile-finance-prod",
        profile_revision=3,
        profile_policy_ids=("policy-finance@7",),
        profile_issuer="agent-bom",
        profile_credential_references=("connection:finance",),
        blueprint_id="finance",
        blueprint_revision=2,
    )


def _runtime(mode: str, *, bypass: bool = False) -> SimpleNamespace:
    settings = SimpleNamespace(
        allow_runtime_profile_dev_bypass=bypass,
        listener_host="127.0.0.1" if bypass else "0.0.0.0",
        audit_sink=None,
    )
    return SimpleNamespace(runtime_profile_mode=mode, settings=settings)


@pytest.mark.parametrize("mode,bypass", [("warn", False), ("enforce", True)])
def test_unresolved_attribution_is_cleared_as_a_whole(monkeypatch, mode, bypass):
    monkeypatch.setattr(gateway_relay_profile, "_profile_failure_code", lambda runtime, ctx: "profile_not_found")
    ctx = _ctx()

    assert asyncio.run(gateway_relay_profile.apply_runtime_profile(_runtime(mode, bypass=bypass), ctx)) is None

    assert ctx.profile_id == ""
    assert ctx.profile_revision == 0
    assert ctx.profile_policy_ids == ()
    assert ctx.profile_issuer == ""
    assert ctx.profile_credential_references == ()
    assert ctx.blueprint_id == ""
    assert ctx.blueprint_revision == 0


@pytest.mark.parametrize("code", ["upstream_not_allowed", "tool_not_allowed"])
def test_out_of_scope_assignment_keeps_its_attribution(monkeypatch, code):
    monkeypatch.setattr(gateway_relay_profile, "_profile_failure_code", lambda runtime, ctx: code)
    ctx = _ctx()

    asyncio.run(gateway_relay_profile.apply_runtime_profile(_runtime("warn"), ctx))

    assert ctx.profile_id == "client-profile-finance-prod"
    assert ctx.profile_issuer == "agent-bom"
    assert ctx.profile_credential_references == ("connection:finance",)
