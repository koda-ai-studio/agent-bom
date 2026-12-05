"""``agent-bom db reencrypt-secrets`` on a live, migrated Postgres through the maintenance role.

Rows are written by the application role through the real Postgres stores
(tenant RLS on), in legacy Fernet, unbound v2 and bound v2 form, for two
tenants. The run must rebind all of them, a second run must change nothing,
and every secret must then open through the production read path with the
unbound fallback switched off.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

from agent_bom.api import connection_crypto as cc
from agent_bom.api.stored_secrets import binding as sb
from agent_bom.api.stored_secrets.targets import SECRET_KINDS, TARGETS
from tests.test_stored_secret_binding import legacy_fernet, unbound_v2

pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_BOM_POSTGRES_URL") or not os.environ.get("AGENT_BOM_POSTGRES_MAINTENANCE_URL"),
    reason="requires a live, migrated PostgreSQL (AGENT_BOM_POSTGRES_URL and AGENT_BOM_POSTGRES_MAINTENANCE_URL)",
)

FORMS = ("legacy", "unbound", "bound")


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    key = Fernet.generate_key().decode("ascii")
    for name in (cc.CONNECTIONS_KEY_ENV, cc.CONNECTIONS_KEY_PROVIDER_ENV, cc.CONNECTIONS_KEY_REF_ENV):
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.delenv(cc.CONNECTIONS_KEY_PROVIDER_ENV, raising=False)
    monkeypatch.delenv(sb.REQUIRE_BOUND_ENV, raising=False)
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, key)
    cc.reset_key_cache()
    yield key
    cc.reset_key_cache()


@pytest.fixture
def tenants() -> Iterator[tuple[str, str]]:
    run = uuid.uuid4().hex[:10]
    pair = (f"reenc-a-{run}", f"reenc-b-{run}")
    yield pair
    from agent_bom.api.postgres_common import _maintenance_connection, bypass_tenant_rls

    with bypass_tenant_rls(audit=False, warn=False), _maintenance_connection() as conn:
        for target in TARGETS:
            conn.execute(f"DELETE FROM {target.table} WHERE tenant_id = ANY(%s)", (list(pair),))  # nosec B608 - static names
        conn.commit()


@contextmanager
def _as_tenant(tenant: str) -> Iterator[None]:
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant

    token = set_current_tenant(tenant)
    try:
        yield
    finally:
        reset_current_tenant(token)


def _access() -> dict[str, tuple[Callable[[str, str, str], None], Callable[[str, str], str]]]:
    from agent_bom.api.connection_store import CloudConnectionRecord
    from agent_bom.api.export_destination_store import ExportDestinationRecord, PostgresExportDestinationStore, open_destination_secret
    from agent_bom.api.model_key_broker import ModelProviderKey
    from agent_bom.api.model_key_sealing import unseal_provider_key
    from agent_bom.api.postgres_connection import PostgresConnectionStore
    from agent_bom.api.postgres_model_key_broker import PostgresModelKeyBrokerStore
    from agent_bom.api.storage.registry_stores import PostgresWebhookSubscriptionStore
    from agent_bom.api.webhook_store import WebhookSubscription
    from agent_bom.cloud.connection_broker import _decrypt_or_fail
    from agent_bom.connectors.endpoints.models import Connection
    from agent_bom.connectors.endpoints.service import open_client_secret
    from agent_bom.connectors.endpoints.store import EndpointStore
    from agent_bom.ticketing.models import TicketingConnectionRecord
    from agent_bom.ticketing.postgres_store import PostgresTicketingStore
    from agent_bom.ticketing.service import _decrypt

    cloud, export, model = PostgresConnectionStore(), PostgresExportDestinationStore(), PostgresModelKeyBrokerStore()
    ticketing, endpoint, webhook = PostgresTicketingStore(), EndpointStore(), PostgresWebhookSubscriptionStore()

    def put_webhook(tenant: str, record_id: str, stored: str) -> None:
        sub = WebhookSubscription(record_id, tenant, "https://hooks.example.test/x", stored, created_at="2026-12-05")
        webhook._put_payload(sub, asdict(sub))  # as earlier releases wrote it

    def read_webhook(tenant: str, record_id: str) -> str:
        record = webhook.get(record_id, tenant_id=tenant)
        assert record is not None
        return record.signing_secret

    def endpoint_connection(tenant: str, record_id: str) -> Any:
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

    def read_endpoint(tenant: str, record_id: str) -> str:
        record = endpoint.get(tenant, record_id)
        assert record is not None
        return open_client_secret(*record)

    def ticket(tenant: str, record_id: str, stored: str) -> Any:
        return TicketingConnectionRecord(record_id, tenant, "jira", "rest", "api_token", "j", "https://jira.example.test", stored)

    def must(record: Any) -> Any:
        assert record is not None
        return record

    return {
        "cloud_connection": (
            lambda t, r, s: cloud.put(
                CloudConnectionRecord(id=r, tenant_id=t, provider="azure", display_name="c", role_ref="x", external_id_encrypted=s)
            ),
            lambda t, r: _decrypt_or_fail(must(cloud.get(t, r))),
        ),
        "endpoint_connector": (lambda t, r, s: endpoint.create(endpoint_connection(t, r), s), read_endpoint),
        "export_destination": (
            lambda t, r, s: export.put(
                ExportDestinationRecord(id=r, tenant_id=t, kind="snowflake", display_name="w", secret_encrypted=s), tenant_id=t
            ),
            lambda t, r: open_destination_secret(must(export.get(t, r))) or "",
        ),
        "model_provider_key": (
            lambda t, r, s: model.put_provider_key(
                ModelProviderKey(provider_key_id=r, tenant_id=t, provider="openai", display_name="k", secret_encrypted=s)
            ),
            lambda t, r: unseal_provider_key(must(model.get_provider_key(r, tenant_id=t))),
        ),
        "ticketing_connection": (
            lambda t, r, s: ticketing.put_connection(ticket(t, r, s)),
            lambda t, r: _decrypt(must(ticketing.get_connection(t, r))),
        ),
        "webhook_signing_secret": (put_webhook, read_webhook),
    }


def _seed(key: str, tenants: tuple[str, str]) -> dict[tuple[str, str, str], str]:
    access = _access()
    expected: dict[tuple[str, str, str], str] = {}
    for kind in SECRET_KINDS:
        put, _ = access[kind]
        for tenant in tenants:
            for form in FORMS:
                record_id = f"{form}-{uuid.uuid4().hex[:12]}"
                plaintext = "placeholder-" + uuid.uuid4().hex
                token = {
                    "legacy": lambda: legacy_fernet(key, plaintext),
                    "unbound": lambda: unbound_v2(plaintext),
                    "bound": lambda: cc.encrypt_secret(plaintext, tenant_id=tenant, record_id=record_id),
                }[form]()
                with _as_tenant(tenant):
                    put(tenant, record_id, "enc:v1:" + token if kind == "webhook_signing_secret" else token)
                expected[(kind, tenant, record_id)] = plaintext
    return expected


def _run_cli(*args: str) -> tuple[int, dict[str, Any]]:
    from agent_bom.cli._db import db_cmd

    result = CliRunner().invoke(db_cmd, ["reencrypt-secrets", "--format", "json", *args])
    return result.exit_code, json.loads(result.output)


def test_postgres_reencrypt_rebinds_two_tenants_and_is_idempotent(
    _key: str, tenants: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = _seed(_key, tenants)
    scope = [arg for tenant in tenants for arg in ("--tenant", tenant)]

    code, dry = _run_cli("--dry-run", *scope)
    assert code == 0 and dry["backend"] == "postgres" and dry["dry_run"] is True
    assert dry["totals"]["legacy"] == dry["totals"]["unbound"] == 2 * len(SECRET_KINDS)
    assert dry["totals"]["rewritten"] == 0

    code, applied = _run_cli("--batch-size", "2", *scope)
    assert code == 0, applied
    for kind in SECRET_KINDS:
        assert applied["types"][kind]["rewritten"] == 4, kind
        assert applied["types"][kind]["conflicts"] == applied["types"][kind]["failed"] == 0, kind

    code, again = _run_cli(*scope)
    assert code == 0
    assert again["totals"]["rewritten"] == 0
    assert again["totals"]["current"] == again["totals"]["scanned"] == 6 * len(SECRET_KINDS)

    monkeypatch.setenv(sb.REQUIRE_BOUND_ENV, "1")
    access = _access()
    for (kind, tenant, record_id), plaintext in expected.items():
        with _as_tenant(tenant):
            assert access[kind][1](tenant, record_id) == plaintext, (kind, tenant)


def test_postgres_undecryptable_row_fails_closed(_key: str, tenants: tuple[str, str]) -> None:
    _seed(_key, tenants)
    foreign = Fernet(Fernet.generate_key()).encrypt(b"placeholder-foreign").decode("ascii")
    put, _ = _access()["model_provider_key"]
    with _as_tenant(tenants[1]):
        put(tenants[1], "zz-foreign", foreign)

    code, report = _run_cli(*[arg for tenant in tenants for arg in ("--tenant", tenant)])

    assert code == 1
    assert report["failures"] == [
        {"type": "model_provider_key", "tenant_id": tenants[1], "record_id": "zz-foreign", "reason": "undecryptable"}
    ]
    assert report["totals"]["rewritten"] == 4 * len(SECRET_KINDS)
