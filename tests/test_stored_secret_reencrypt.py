"""``agent-bom db reencrypt-secrets`` on SQLite: every secret type, two tenants, mixed forms.

Rows are seeded through the real stores in legacy Fernet, unbound v2 and bound
v2 form; after the run every row is bound under the primary key and opens
through the production read path with the unbound fallback switched off.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

from agent_bom.api import connection_crypto as cc
from agent_bom.api.stored_secrets import binding as sb
from agent_bom.api.stored_secrets.backends import SQLiteSecretRows
from agent_bom.api.stored_secrets.reencrypt import reencrypt_secrets
from agent_bom.api.stored_secrets.targets import SECRET_KINDS, TARGETS
from tests.test_stored_secret_binding import legacy_fernet, unbound_v2

TENANTS = ("tenant-a", "tenant-b")
FORMS = ("legacy", "unbound", "bound")


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    key = Fernet.generate_key().decode("ascii")
    for name in (cc.CONNECTIONS_KEY_ENV, cc.CONNECTIONS_KEY_PROVIDER_ENV, cc.CONNECTIONS_KEY_REF_ENV):
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    for name in (cc.CONNECTIONS_KEY_PROVIDER_ENV, sb.REQUIRE_BOUND_ENV, "AGENT_BOM_DB", "AGENT_BOM_AUDIT_DB", "AGENT_BOM_POSTGRES_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, key)
    cc.reset_key_cache()
    yield key
    cc.reset_key_cache()


def _token(form: str, key: str, plaintext: str, tenant: str, record_id: str) -> str:
    if form == "legacy":
        return legacy_fernet(key, plaintext)
    if form == "unbound":
        return unbound_v2(plaintext)
    return cc.encrypt_secret(plaintext, tenant_id=tenant, record_id=record_id)


# ── seeding through the real stores, and reading back through the production path ──


def _cloud(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from agent_bom.api.connection_store import CloudConnectionRecord, SQLiteConnectionStore
    from agent_bom.cloud.connection_broker import _decrypt_or_fail

    store = SQLiteConnectionStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        store.put(
            CloudConnectionRecord(
                id=record_id, tenant_id=tenant, provider="azure", display_name="c", role_ref="r", external_id_encrypted=stored
            )
        )

    def read(tenant: str, record_id: str) -> str:
        record = store.get(tenant, record_id)
        assert record is not None
        return _decrypt_or_fail(record)

    return put, read


def _endpoint(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from agent_bom.connectors.endpoints.models import Connection
    from agent_bom.connectors.endpoints.service import open_client_secret
    from agent_bom.connectors.endpoints.store import EndpointStore

    store = EndpointStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        connection = Connection(
            id=record_id,
            tenant_id=tenant,
            created_at="2026-12-05T00:00:00+00:00",
            name="jamf",
            provider="jamf",
            account_id="acme.jamfcloud.com",
            jamf_url="https://acme.jamfcloud.com",
            client_id="client",
        )
        store.create(connection, stored)

    def read(tenant: str, record_id: str) -> str:
        record = store.get(tenant, record_id)
        assert record is not None
        return open_client_secret(*record)

    return put, read


def _export(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from agent_bom.api.export_destination_store import ExportDestinationRecord, SQLiteExportDestinationStore, open_destination_secret

    store = SQLiteExportDestinationStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        record = ExportDestinationRecord(id=record_id, tenant_id=tenant, kind="snowflake", display_name="w", secret_encrypted=stored)
        store.put(record, tenant_id=tenant)

    def read(tenant: str, record_id: str) -> str:
        record = store.get(tenant, record_id)
        assert record is not None
        return open_destination_secret(record) or ""

    return put, read


def _model(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from agent_bom.api.model_key_broker import ModelProviderKey, SQLiteModelKeyBrokerStore
    from agent_bom.api.model_key_sealing import unseal_provider_key

    store = SQLiteModelKeyBrokerStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        store.put_provider_key(
            ModelProviderKey(provider_key_id=record_id, tenant_id=tenant, provider="openai", display_name="k", secret_encrypted=stored)
        )

    def read(tenant: str, record_id: str) -> str:
        record = store.get_provider_key(record_id, tenant_id=tenant)
        assert record is not None
        return unseal_provider_key(record)

    return put, read


def _ticketing(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from agent_bom.ticketing.connection_store import SQLiteTicketingStore
    from agent_bom.ticketing.models import TicketingConnectionRecord
    from agent_bom.ticketing.service import _decrypt

    store = SQLiteTicketingStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        store.put_connection(
            TicketingConnectionRecord(
                id=record_id,
                tenant_id=tenant,
                provider="jira",
                transport="rest",
                auth_method="api_token",
                display_name="j",
                endpoint="https://jira.example.test",
                secret_encrypted=stored,
            )
        )

    def read(tenant: str, record_id: str) -> str:
        record = store.get_connection(tenant, record_id)
        assert record is not None
        return _decrypt(record)

    return put, read


def _webhook(db: str) -> tuple[Callable[[str, str, str], None], Callable[[str, str], str]]:
    from dataclasses import asdict

    from agent_bom.api.webhook_store import SQLiteWebhookSubscriptionStore, WebhookSubscription

    store = SQLiteWebhookSubscriptionStore(db)

    def put(tenant: str, record_id: str, stored: str) -> None:
        sub = WebhookSubscription(
            subscription_id=record_id, tenant_id=tenant, url="https://hooks.example.test/x", signing_secret=stored, created_at="2026-12-05"
        )
        # Store the value as-is: these rows model what earlier releases wrote.
        store._put_payload((record_id, tenant, sub.status, sub.created_at), asdict(sub))

    def read(tenant: str, record_id: str) -> str:
        record = store.get(record_id, tenant_id=tenant)
        assert record is not None
        return record.signing_secret

    return put, read


ACCESS = {
    "cloud_connection": _cloud,
    "endpoint_connector": _endpoint,
    "export_destination": _export,
    "model_provider_key": _model,
    "ticketing_connection": _ticketing,
    "webhook_signing_secret": _webhook,
}


def _stored(kind: str, token: str) -> str:
    return "enc:v1:" + token if kind == "webhook_signing_secret" else token


def _seed(db: str, key: str) -> dict[tuple[str, str, str], str]:
    """One row per (type, tenant, form); returns the expected plaintext per row."""
    expected: dict[tuple[str, str, str], str] = {}
    for kind in SECRET_KINDS:
        put, _ = ACCESS[kind](db)
        for tenant in TENANTS:
            for form in FORMS:
                record_id = f"{form}-{uuid.uuid4().hex[:8]}"
                plaintext = "placeholder-" + uuid.uuid4().hex
                put(tenant, record_id, _stored(kind, _token(form, key, plaintext, tenant, record_id)))
                expected[(kind, tenant, record_id)] = plaintext
    return expected


def _assert_all_bound(db: str, expected: dict[tuple[str, str, str], str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(sb.REQUIRE_BOUND_ENV, "1")
    for (kind, tenant, record_id), plaintext in expected.items():
        _, read = ACCESS[kind](db)
        assert read(tenant, record_id) == plaintext, (kind, tenant, record_id)
    monkeypatch.delenv(sb.REQUIRE_BOUND_ENV)


@pytest.fixture
def db(tmp_path: Path) -> str:
    return str(tmp_path / "control.db")


def test_mixed_rows_across_two_tenants_are_all_rebound(db: str, _key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = _seed(db, _key)

    report = reencrypt_secrets(SQLiteSecretRows(db), batch_size=2)

    assert report.ok
    for kind in SECRET_KINDS:
        counts = report.types[kind]
        assert (counts.scanned, counts.legacy, counts.unbound, counts.current) == (6, 2, 2, 2), kind
        assert (counts.rewritten, counts.conflicts, counts.failed) == (4, 0, 0), kind
    _assert_all_bound(db, expected, monkeypatch)


def test_second_run_is_a_no_op(db: str, _key: str) -> None:
    _seed(db, _key)
    reencrypt_secrets(SQLiteSecretRows(db))

    again = reencrypt_secrets(SQLiteSecretRows(db))

    assert again.ok
    assert again.totals()["rewritten"] == 0
    assert again.totals()["current"] == again.totals()["scanned"] == 6 * len(SECRET_KINDS)


def test_dry_run_counts_and_changes_nothing(db: str, _key: str) -> None:
    import sqlite3

    _seed(db, _key)
    before = sqlite3.connect(db).iterdump()
    snapshot = "\n".join(before)

    report = reencrypt_secrets(SQLiteSecretRows(db), dry_run=True)

    assert report.dry_run and report.ok
    assert report.totals()["rewritten"] == 0
    assert report.totals()["legacy"] == report.totals()["unbound"] == 2 * len(SECRET_KINDS)
    assert "\n".join(sqlite3.connect(db).iterdump()) == snapshot


def test_crash_midway_then_resume(db: str, _key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = _seed(db, _key)
    real_swap = SQLiteSecretRows.swap
    calls = {"n": 0}

    def crash_on_third_batch(self, target, tenant_id, changes):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("simulated crash")
        return real_swap(self, target, tenant_id, changes)

    monkeypatch.setattr(SQLiteSecretRows, "swap", crash_on_third_batch)
    with pytest.raises(RuntimeError, match="simulated crash"):
        reencrypt_secrets(SQLiteSecretRows(db), batch_size=1)
    monkeypatch.setattr(SQLiteSecretRows, "swap", real_swap)

    partial = reencrypt_secrets(SQLiteSecretRows(db), dry_run=True)
    assert partial.totals()["current"] == 2 * len(SECRET_KINDS) + 2  # the two committed batches stuck

    resumed = reencrypt_secrets(SQLiteSecretRows(db), batch_size=1)
    assert resumed.ok
    assert resumed.totals()["rewritten"] == 4 * len(SECRET_KINDS) - 2
    _assert_all_bound(db, expected, monkeypatch)


def test_rotated_key_list_moves_everything_to_the_new_primary(db: str, _key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = _seed(db, _key)
    new_primary = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, f"{new_primary},{_key}")
    cc.reset_key_cache()

    report = reencrypt_secrets(SQLiteSecretRows(db))
    assert report.ok
    assert report.totals()["stale_key"] == 2 * len(SECRET_KINDS)  # bound rows sealed under the retired key
    assert report.totals()["rewritten"] == 6 * len(SECRET_KINDS)

    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, new_primary)  # retire the old key
    cc.reset_key_cache()
    _assert_all_bound(db, expected, monkeypatch)


def test_undecryptable_row_is_reported_skipped_and_fails_the_run(db: str, _key: str) -> None:
    import sqlite3

    expected = _seed(db, _key)
    put, _ = _export(db)
    foreign = Fernet(Fernet.generate_key()).encrypt(b"placeholder-foreign").decode("ascii")
    put("tenant-b", "zz-foreign", foreign)

    report = reencrypt_secrets(SQLiteSecretRows(db))

    assert not report.ok
    assert report.failures == [
        {"type": "export_destination", "tenant_id": "tenant-b", "record_id": "zz-foreign", "reason": "undecryptable"}
    ]
    assert report.totals()["rewritten"] == 4 * len(SECRET_KINDS)
    row = sqlite3.connect(db).execute("SELECT secret_encrypted FROM export_destinations WHERE id = 'zz-foreign'").fetchone()
    assert row[0] == foreign
    assert len(expected) == 6 * len(SECRET_KINDS)


def test_plaintext_webhook_secret_is_sealed(db: str, _key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    put, read = _webhook(db)
    put("tenant-a", "whsub_plain", "placeholder-plain")

    report = reencrypt_secrets(SQLiteSecretRows(db), kinds=["webhook_signing_secret"])

    assert report.types["webhook_signing_secret"].plaintext == 1
    assert report.types["webhook_signing_secret"].rewritten == 1
    import sqlite3

    raw = sqlite3.connect(db).execute("SELECT data FROM webhook_subscriptions").fetchone()[0]
    assert json.loads(raw)["signing_secret"].startswith("enc:v1:v2:")
    monkeypatch.setenv(sb.REQUIRE_BOUND_ENV, "1")
    assert read("tenant-a", "whsub_plain") == "placeholder-plain"


def test_concurrent_write_is_not_overwritten(db: str, _key: str) -> None:
    put, read = _export(db)
    put("tenant-a", "row-1", legacy_fernet(_key, "placeholder-old"))
    rows = SQLiteSecretRows(db)
    export = next(t for t in TARGETS if t.kind == "export_destination")
    old = rows.rows(export, "tenant-a", after="", limit=10)[0][1]
    put("tenant-a", "row-1", cc.encrypt_secret("placeholder-new", tenant_id="tenant-a", record_id="row-1"))

    assert rows.swap(export, "tenant-a", [("row-1", old, "v2:stale")]) == 0
    assert read("tenant-a", "row-1") == "placeholder-new"


# ── CLI ─────────────────────────────────────────────────────────────────────


def test_cli_dry_run_prints_counts_and_never_values(db: str, _key: str) -> None:
    from agent_bom.cli._db import db_cmd

    expected = _seed(db, _key)
    result = CliRunner().invoke(db_cmd, ["reencrypt-secrets", "--db", db, "--dry-run", "--format", "json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["dry_run"] is True and payload["backend"] == "sqlite"
    assert payload["types"]["model_provider_key"]["legacy"] == 2
    for plaintext in expected.values():
        assert plaintext not in result.output


def test_cli_apply_writes_one_audit_entry_and_fails_closed(db: str, _key: str) -> None:
    import sqlite3

    from agent_bom.cli._db import db_cmd

    _seed(db, _key)
    put, _ = _ticketing(db)
    put("tenant-a", "zz-bad", "v2:" + "A" * 40)

    result = CliRunner().invoke(db_cmd, ["reencrypt-secrets", "--db", db])

    assert result.exit_code == 1
    assert "FAILED ticketing_connection tenant=tenant-a id=zz-bad" in result.output
    entries = sqlite3.connect(db).execute("SELECT action, details FROM audit_log WHERE action = 'stored_secrets.reencrypt'").fetchall()
    assert len(entries) == 1
    details = json.loads(entries[0][1])
    assert (details["mode"], details["outcome"], details["source"]) == ("apply", "failed", "sqlite")
    assert details["class_counts"]["total.rewritten"] == 4 * len(SECRET_KINDS)
    assert "_truncated" not in details["class_counts"]
    assert details["class_counts"]["total.failed"] == details["class_counts"]["ticketing_connection.failed"] == 1


def test_cli_refuses_without_a_key(db: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_bom.cli._db import db_cmd

    monkeypatch.delenv(cc.CONNECTIONS_KEY_ENV)
    cc.reset_key_cache()
    result = CliRunner().invoke(db_cmd, ["reencrypt-secrets", "--db", db])
    assert result.exit_code != 0
    assert "not configured" in result.output
