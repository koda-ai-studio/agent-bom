"""Gateway requests become scoped durable evidence, never execution claims."""

from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

from agent_bom import agent_identity
from agent_bom.api.agent_identity_store import InMemoryAgentIdentityStore, issue_identity, set_agent_identity_store, verify_token
from agent_bom.api.behaviour_profile_store import SqlBehaviourProfileStore, set_behaviour_profile_store
from agent_bom.api.mcp_config_store import InMemoryMcpConfigStore, McpClientConfigAssignment, set_mcp_config_store
from agent_bom.api.storage.sql import SQLiteBackend
from agent_bom.gateway_server import GatewaySettings, create_gateway_app
from agent_bom.gateway_upstreams import UpstreamConfig, UpstreamRegistry


@pytest.mark.parametrize("mode,broken", [("enforce", False), ("enforce", True), ("warn", True)])
def test_gateway_profile_persists_without_request_secrets_and_failure_is_explicit(tmp_path, monkeypatch, mode, broken):
    monkeypatch.setenv("BEHAVIOUR_TEST_TOKEN", "runtime-fixture-value")
    database = str(tmp_path / "behaviour.db")
    store = SqlBehaviourProfileStore(SQLiteBackend(database))
    identities = InMemoryAgentIdentityStore()
    identity, token = issue_identity(
        identities, agent_id="same-name", tenant_id="default", blueprint_id="finance", allowed_tools=["read_file"]
    )
    set_agent_identity_store(identities)
    agent_identity.set_local_identity_verifier(lambda raw: verify_token(identities, raw))
    profiles = InMemoryMcpConfigStore()
    profiles.put(
        McpClientConfigAssignment(
            config_id="managed-prod",
            name="Managed",
            tenant_id="default",
            profile_id="finance",
            identity_id=identity.identity_id,
            connector_ids=["filesystem"],
            allowed_tools=["read_file"],
            connection_ids=["binding-a"],
            environment="prod",
            issuer="agent-bom",
            revision=3,
        )
    )
    set_mcp_config_store(profiles)
    events, forwarded = [], []

    class UnavailableStore:
        def record(self, _observation):
            raise OSError("private backend diagnostic")

    async def audit(event):
        events.append(event)

    async def upstream(_upstream, message, _headers):
        forwarded.append(message)
        return {"jsonrpc": "2.0", "id": message["id"], "result": {"content": []}}

    set_behaviour_profile_store(UnavailableStore() if broken else store)
    settings = GatewaySettings(
        registry=UpstreamRegistry(
            [
                UpstreamConfig(
                    name="filesystem",
                    url="https://fixture.invalid/path?private=value",
                    account_id="account-a",
                    auth="bearer",
                    token_env="BEHAVIOUR_TEST_TOKEN",
                    credential_reference="connection:binding-b",
                )
            ]
        ),
        policy={},
        upstream_caller=upstream,
        audit_sink=audit,
        listener_host="0.0.0.0",
        bearer_token="transport-token",
        bearer_token_expires_at=(datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        runtime_profile_enforcement_mode=mode,
        runtime_profile_environment="prod",
    )
    try:
        with TestClient(create_gateway_app(settings)) as client:
            response = client.post(
                "/mcp/filesystem",
                headers={"Authorization": "Bearer transport-token"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "private-request-content"}, "_meta": {"agent_identity": token}},
                },
            )
        assert response.status_code == 200, response.text
        assert bool(forwarded) is not (broken and mode == "enforce")
        if broken:
            assert "gateway.behaviour_profile_unavailable" in {event.get("action") for event in events}
            assert "private backend diagnostic" not in repr(events) + response.text
        else:
            restored = SqlBehaviourProfileStore(SQLiteBackend(database)).get("default", identity.identity_id, "agent-bom")
            assert len(restored["observations"]) == 1
            assert restored["observations"][0]["decision"] == "allow"
            assert restored["observations"][0]["destination"] == "https://fixture.invalid"
            assert restored["alerts"][0]["type"] == "credential_outside_binding"
            for private in (token, "private-request-content", "private=value"):
                assert private not in repr(restored)
    finally:
        set_behaviour_profile_store(None)
        set_agent_identity_store(None)
        set_mcp_config_store(None)
        agent_identity.set_local_identity_verifier(None)


def test_gateway_distinguishes_accounts_without_display_name_matching(tmp_path):
    import asyncio
    from types import SimpleNamespace

    from agent_bom.api.gateway_relay_behaviour import record_behaviour
    from agent_bom.api.gateway_relay_context import ToolDecision

    store = SqlBehaviourProfileStore(SQLiteBackend(str(tmp_path / "accounts.db")))
    set_behaviour_profile_store(store)
    events = []

    async def audit(event):
        events.append(event)

    runtime = SimpleNamespace(runtime_profile_mode="enforce", audit=audit)
    ctx = SimpleNamespace(
        message={"method": "tools/call"},
        tenant_id="tenant-a",
        profile_identity_id="managed-1",
        profile_issuer="issuer-a",
        profile_id="binding",
        profile_revision=1,
        profile_credential_references=(),
        upstream=UpstreamConfig(name="same-name", url="https://example.invalid", account_id="account-a"),
    )
    decision = ToolDecision(tool_name="read", arguments={}, allowed=True, reason="")
    try:
        asyncio.run(record_behaviour(runtime, ctx, decision))
        ctx.upstream = UpstreamConfig(name="same-name", url="https://example.invalid", account_id="account-b")
        asyncio.run(record_behaviour(runtime, ctx, decision))
        profile = store.get("tenant-a", "managed-1", "issuer-a")
        assert len({row["upstream_id"] for row in profile["observations"]}) == 2
        assert profile["alerts"][0]["type"] == "novel_upstream"
        ctx.profile_identity_id = "managed-2"
        asyncio.run(record_behaviour(runtime, ctx, decision))
        assert store.get("tenant-a", "managed-2", "issuer-a")["alerts"] == []
        ctx.message = {"method": "resources/read"}
        asyncio.run(record_behaviour(runtime, ctx, decision))
        assert len(store.get("tenant-a", "managed-2", "issuer-a")["observations"]) == 1
    finally:
        set_behaviour_profile_store(None)
