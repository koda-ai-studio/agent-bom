"""Every stored-secret type seals to its own tenant and record and still reads rows from before binding.

Each case drives the production write path and the production read path for
one secret type. A ciphertext moved to another tenant's or another record's
row must not open; legacy Fernet and v2 written without context must.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import pytest
from cryptography.fernet import Fernet

from agent_bom.api import connection_crypto as cc
from agent_bom.api.stored_secrets import binding as sb
from tests.test_stored_secret_binding import legacy_fernet, unbound_v2


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    key = Fernet.generate_key().decode("ascii")
    for name in (cc.CONNECTIONS_KEY_ENV, cc.CONNECTIONS_KEY_PROVIDER_ENV, cc.CONNECTIONS_KEY_REF_ENV):
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.delenv(cc.CONNECTIONS_KEY_PROVIDER_ENV, raising=False)
    monkeypatch.delenv(sb.REQUIRE_BOUND_ENV, raising=False)
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, key)
    cc.reset_key_cache()
    sb.reset_fallback_counts()
    yield key
    cc.reset_key_cache()


def _secret() -> str:
    return "placeholder-" + uuid.uuid4().hex


@dataclass(frozen=True)
class SecretType:
    """``write`` returns (record_id, stored value); ``read`` returns plaintext or raises."""

    kind: str
    write: Callable[[str, str], tuple[str, str]]
    read: Callable[[str, str, str], str]
    wrap: Callable[[str], str] = lambda token: token


# ── webhook signing secrets ─────────────────────────────────────────────────


def _webhook_sub(tenant: str, record_id: str, secret: str):
    from agent_bom.api.webhook_store import WebhookSubscription

    return WebhookSubscription(subscription_id=record_id, tenant_id=tenant, url="https://hooks.example.test/x", signing_secret=secret)


def _webhook_write(tenant: str, secret: str) -> tuple[str, str]:
    from agent_bom.api.webhook_store import storage_payload

    record_id = f"whsub_{uuid.uuid4().hex[:16]}"
    return record_id, storage_payload(_webhook_sub(tenant, record_id, secret))["signing_secret"]


def _webhook_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.api.webhook_store import unseal_subscription

    opened = unseal_subscription(_webhook_sub(tenant, record_id, stored)).signing_secret
    if not opened:
        raise cc.ConnectionSecretError("dropped")
    return opened


# ── model provider keys ─────────────────────────────────────────────────────


def _model_write(tenant: str, secret: str) -> tuple[str, str]:
    from agent_bom.api.model_key_broker import InMemoryModelKeyBrokerStore, register_provider_key

    record = register_provider_key(InMemoryModelKeyBrokerStore(), tenant_id=tenant, provider="openai", display_name="k", api_key=secret)
    return record.provider_key_id, record.secret_encrypted


def _model_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.api.model_key_broker import ModelProviderKey
    from agent_bom.api.model_key_sealing import unseal_provider_key

    return unseal_provider_key(
        ModelProviderKey(provider_key_id=record_id, tenant_id=tenant, provider="openai", display_name="k", secret_encrypted=stored)
    )


# ── export destinations ─────────────────────────────────────────────────────


def _export_record(tenant: str, record_id: str, stored: str):
    from agent_bom.api.export_destination_store import ExportDestinationRecord

    return ExportDestinationRecord(id=record_id, tenant_id=tenant, kind="snowflake", display_name="w", secret_encrypted=stored)


def _export_write(tenant: str, secret: str) -> tuple[str, str]:
    from starlette.testclient import TestClient

    from agent_bom.api.export_destination_store import (
        InMemoryExportDestinationStore,
        get_export_destination_store,
        set_export_destination_store,
    )
    from agent_bom.api.server import app, configure_api_from_env

    set_export_destination_store(InMemoryExportDestinationStore())
    configure_api_from_env()
    headers = {"X-Agent-Bom-Role": "admin", "X-Agent-Bom-Tenant-ID": tenant, "X-Agent-Bom-Proxy-Secret": _PROXY_SECRET}
    body = {"kind": "snowflake", "display_name": "w", "config": {"account": "acct"}, "secret": secret}
    response = TestClient(app).post("/v1/exports/destinations", json=body, headers=headers)
    assert response.status_code == 201, response.text
    record_id = response.json()["id"]
    record = get_export_destination_store().get(tenant, record_id)
    assert record is not None
    return record_id, record.secret_encrypted


def _export_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.api.export_destination_store import open_destination_secret

    opened = open_destination_secret(_export_record(tenant, record_id, stored))
    assert opened is not None
    return opened


# ── endpoint connectors ─────────────────────────────────────────────────────


class _CapturingEndpointStore:
    def __init__(self) -> None:
        self.created: tuple[object, str] | None = None

    def create(self, connection: object, encrypted: str) -> None:
        self.created = (connection, encrypted)


def _endpoint_connection(tenant: str, record_id: str):
    from agent_bom.connectors.endpoints.models import Connection

    return Connection(
        id=record_id,
        tenant_id=tenant,
        created_at="2026-12-05T00:00:00+00:00",
        name="jamf",
        provider="jamf",
        account_id="acme.jamfcloud.com",
        jamf_url="https://acme.jamfcloud.com",
        client_id="client",
    )


def _endpoint_write(tenant: str, secret: str) -> tuple[str, str]:
    from agent_bom.connectors.endpoints.models import ConnectionCreate
    from agent_bom.connectors.endpoints.service import create_connection

    store = _CapturingEndpointStore()
    body = ConnectionCreate(
        name="jamf",
        provider="jamf",
        account_id="acme.jamfcloud.com",
        jamf_url="https://acme.jamfcloud.com",
        client_id="client",
        client_secret=secret,
    )
    connection = create_connection(store, tenant, body)  # type: ignore[arg-type]
    assert store.created is not None
    return connection.id, store.created[1]


def _endpoint_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.connectors.endpoints.service import open_client_secret

    return open_client_secret(_endpoint_connection(tenant, record_id), stored)


# ── ticketing connections ───────────────────────────────────────────────────


def _ticketing_write(tenant: str, secret: str) -> tuple[str, str]:
    from starlette.testclient import TestClient

    from agent_bom.api.server import app, configure_api_from_env
    from agent_bom.ticketing.connection_store import InMemoryTicketingStore, get_ticketing_store, set_ticketing_store

    set_ticketing_store(InMemoryTicketingStore())
    configure_api_from_env()
    headers = {"X-Agent-Bom-Role": "admin", "X-Agent-Bom-Tenant-ID": tenant, "X-Agent-Bom-Proxy-Secret": _PROXY_SECRET}
    body = {
        "provider": "jira",
        "transport": "rest",
        "auth_method": "api_token",
        "display_name": "jira",
        "endpoint": "https://acme.atlassian.example",
        "secret": secret,
        "auth_params": {"email": "ops@example.test"},
    }
    response = TestClient(app).post("/v1/ticketing/connections", json=body, headers=headers)
    assert response.status_code in (200, 201), response.text
    payload = response.json()
    record_id = payload.get("id") or payload["connection"]["id"]
    record = get_ticketing_store().get_connection(tenant, record_id)
    assert record is not None
    return record_id, record.secret_encrypted


def _ticketing_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.ticketing.models import TicketingConnectionRecord
    from agent_bom.ticketing.service import _decrypt

    record = TicketingConnectionRecord(
        id=record_id,
        tenant_id=tenant,
        provider="jira",
        transport="rest",
        auth_method="api_token",
        display_name="jira",
        endpoint="https://acme.atlassian.example",
        secret_encrypted=stored,
    )
    return _decrypt(record)


# ── cloud connections ───────────────────────────────────────────────────────


def _cloud_record(tenant: str, record_id: str, stored: str):
    from agent_bom.api.connection_store import CloudConnectionRecord

    return CloudConnectionRecord(
        id=record_id,
        tenant_id=tenant,
        provider="azure",
        display_name="c",
        role_ref="role",
        external_id_encrypted=stored,
    )


def _cloud_write(tenant: str, secret: str) -> tuple[str, str]:
    from starlette.testclient import TestClient

    from agent_bom.api.connection_store import InMemoryConnectionStore, get_connection_store, set_connection_store
    from agent_bom.api.server import app, configure_api_from_env

    set_connection_store(InMemoryConnectionStore())
    configure_api_from_env()
    headers = {"X-Agent-Bom-Role": "admin", "X-Agent-Bom-Tenant-ID": tenant, "X-Agent-Bom-Proxy-Secret": _PROXY_SECRET}
    body = {
        "provider": "aws",
        "display_name": "c",
        "role_ref": "arn:aws:iam::123456789012:role/agent-bom-readonly",
        "external_id": secret,
        "auto_scan_on_create": False,
    }
    response = TestClient(app).post("/v1/cloud/connections", json=body, headers=headers)
    assert response.status_code == 201, response.text
    record_id = response.json()["id"]
    record = get_connection_store().get(tenant, record_id)
    assert record is not None
    return record_id, record.external_id_encrypted


def _cloud_read(tenant: str, record_id: str, stored: str) -> str:
    from agent_bom.cloud.connection_broker import _decrypt_or_fail

    return _decrypt_or_fail(_cloud_record(tenant, record_id, stored))


_PROXY_SECRET = "placeholder-proxy-secret-" + "x" * 16

TYPES = {
    "webhook_signing_secret": SecretType("webhook_signing_secret", _webhook_write, _webhook_read, wrap=lambda token: "enc:v1:" + token),
    "model_provider_key": SecretType("model_provider_key", _model_write, _model_read),
    "export_destination": SecretType("export_destination", _export_write, _export_read),
    "endpoint_connector": SecretType("endpoint_connector", _endpoint_write, _endpoint_read),
    "ticketing_connection": SecretType("ticketing_connection", _ticketing_write, _ticketing_read),
    "cloud_connection": SecretType("cloud_connection", _cloud_write, _cloud_read),
}


@pytest.fixture
def _api_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", raising=False)
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH", "1")
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH_SECRET", _PROXY_SECRET)
    monkeypatch.setattr("agent_bom.api.routes.ticketing.validate_url", lambda *a, **k: None)
    yield
    from agent_bom.api.server import configure_api_from_env

    monkeypatch.undo()
    configure_api_from_env()


@pytest.mark.parametrize("name", sorted(TYPES))
def test_bound_round_trip(name: str, _api_env: None) -> None:
    kind = TYPES[name]
    secret = _secret()
    record_id, stored = kind.write("tenant-a", secret)

    assert kind.read("tenant-a", record_id, stored) == secret
    token = stored.removeprefix("enc:v1:")
    assert sb.inspect_stored_secret(token, tenant_id="tenant-a", record_id=record_id) == (secret, sb.STATE_CURRENT)
    assert sb.fallback_counts() == {}


@pytest.mark.parametrize("name", sorted(TYPES))
def test_ciphertext_moved_to_another_tenant_or_record_does_not_open(name: str, _api_env: None) -> None:
    kind = TYPES[name]
    record_id, stored = kind.write("tenant-a", _secret())

    for tenant, row in (("tenant-b", record_id), ("tenant-a", record_id + "-other")):
        with pytest.raises(Exception) as excinfo:
            kind.read(tenant, row, stored)
        assert "placeholder-" not in str(excinfo.value)


@pytest.mark.parametrize("name", sorted(TYPES))
def test_rows_from_before_binding_still_open(name: str, _key: str) -> None:
    kind = TYPES[name]
    legacy, unbound = _secret(), _secret()

    assert kind.read("tenant-a", "row-1", kind.wrap(legacy_fernet(_key, legacy))) == legacy
    assert kind.read("tenant-a", "row-1", kind.wrap(unbound_v2(unbound))) == unbound
    assert sb.fallback_counts() == {(name, sb.STATE_LEGACY): 1, (name, sb.STATE_UNBOUND): 1}


def test_every_production_caller_binds_context() -> None:
    """No module outside the crypto core encrypts or opens a stored secret without its owner."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "src" / "agent_bom"
    offenders = []
    for path in root.rglob("*.py"):
        if path.name == "connection_crypto.py" or path.relative_to(root).as_posix() == "api/stored_secrets/binding.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name == "decrypt_secret":
                offenders.append(f"{path.relative_to(root)}:{node.lineno} uses decrypt_secret; use open_stored_secret")
            if name in {"encrypt_secret", "open_stored_secret"} and not {"tenant_id", "record_id"} <= {k.arg for k in node.keywords}:
                offenders.append(f"{path.relative_to(root)}:{node.lineno} {name} without tenant_id/record_id")
    assert offenders == []
