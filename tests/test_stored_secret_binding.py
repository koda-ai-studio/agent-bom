"""Stored secrets open only under their owning tenant and record, with an explicit legacy fallback."""

from __future__ import annotations

import base64
import logging
import os
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_bom.api import connection_crypto as cc
from agent_bom.api.stored_secrets import binding as sb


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
    sb.reset_fallback_counts()


def unbound_v2(plaintext: str) -> str:
    """The v2 envelope as written before associated-data binding reached this call site."""
    nonce = os.urandom(12)
    sealed = AESGCM(cc._aead_keys()[0]).encrypt(nonce, plaintext.encode("utf-8"), cc._v2_aad("", ""))
    return cc.V2_PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def legacy_fernet(key: str, plaintext: str) -> str:
    return Fernet(key.encode("ascii")).encrypt(plaintext.encode("utf-8")).decode("ascii")


def test_encrypt_refuses_to_write_without_tenant_and_record() -> None:
    for tenant_id, record_id in (("", "row-1"), ("tenant-a", ""), ("", "")):
        with pytest.raises(cc.ConnectionSecretError, match="tenant and record"):
            cc.encrypt_secret("value-1", tenant_id=tenant_id, record_id=record_id)


def test_bound_round_trip_reports_current() -> None:
    token = cc.encrypt_secret("value-1", tenant_id="tenant-a", record_id="row-1")

    assert sb.open_stored_secret(token, kind="webhook_signing_secret", tenant_id="tenant-a", record_id="row-1") == "value-1"
    assert sb.inspect_stored_secret(token, tenant_id="tenant-a", record_id="row-1") == ("value-1", sb.STATE_CURRENT)
    assert sb.fallback_counts() == {}


@pytest.mark.parametrize(("tenant_id", "record_id"), [("tenant-b", "row-1"), ("tenant-a", "row-2"), ("tenant-b", "row-2")])
def test_bound_ciphertext_copied_to_another_row_fails(tenant_id: str, record_id: str) -> None:
    token = cc.encrypt_secret("value-1", tenant_id="tenant-a", record_id="row-1")

    with pytest.raises(cc.ConnectionSecretError):
        sb.open_stored_secret(token, kind="model_provider_key", tenant_id=tenant_id, record_id=record_id)


def test_open_requires_context() -> None:
    token = cc.encrypt_secret("value-1", tenant_id="tenant-a", record_id="row-1")
    with pytest.raises(cc.ConnectionSecretError, match="tenant and record"):
        sb.open_stored_secret(token, kind="model_provider_key", tenant_id="", record_id="row-1")


def test_unbound_v2_and_legacy_fernet_still_open_and_are_counted(_key: str, caplog: pytest.LogCaptureFixture) -> None:
    unbound = unbound_v2("value-unbound")
    legacy = legacy_fernet(_key, "value-legacy")

    with caplog.at_level(logging.WARNING, logger=sb.__name__):
        for _ in range(3):
            assert sb.open_stored_secret(unbound, kind="export_destination", tenant_id="tenant-a", record_id="row-1") == "value-unbound"
            assert sb.open_stored_secret(legacy, kind="export_destination", tenant_id="tenant-a", record_id="row-1") == "value-legacy"

    assert sb.fallback_counts() == {("export_destination", sb.STATE_UNBOUND): 3, ("export_destination", sb.STATE_LEGACY): 3}
    warnings = [r.getMessage() for r in caplog.records if r.name == sb.__name__]
    assert len(warnings) == 2, warnings
    assert all("reencrypt-secrets" in message for message in warnings)
    assert not any("value-" in message for message in warnings)


def test_inspect_classifies_every_form(_key: str) -> None:
    assert sb.inspect_stored_secret(unbound_v2("a"), tenant_id="t", record_id="r") == ("a", sb.STATE_UNBOUND)
    assert sb.inspect_stored_secret(legacy_fernet(_key, "b"), tenant_id="t", record_id="r") == ("b", sb.STATE_LEGACY)


def test_bound_under_a_retired_key_reports_stale(monkeypatch: pytest.MonkeyPatch, _key: str) -> None:
    token = cc.encrypt_secret("value-1", tenant_id="tenant-a", record_id="row-1")
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, f"{Fernet.generate_key().decode('ascii')},{_key}")
    cc.reset_key_cache()

    assert sb.inspect_stored_secret(token, tenant_id="tenant-a", record_id="row-1") == ("value-1", sb.STATE_STALE_KEY)
    assert sb.open_stored_secret(token, kind="cloud_connection", tenant_id="tenant-a", record_id="row-1") == "value-1"
    assert sb.fallback_counts() == {}


def test_require_bound_refuses_unbound_and_legacy(monkeypatch: pytest.MonkeyPatch, _key: str) -> None:
    monkeypatch.setenv(sb.REQUIRE_BOUND_ENV, "1")
    for token in (unbound_v2("x"), legacy_fernet(_key, "x")):
        with pytest.raises(cc.ConnectionSecretError, match="reencrypt-secrets"):
            sb.open_stored_secret(token, kind="ticketing_connection", tenant_id="t", record_id="r")
    bound = cc.encrypt_secret("x", tenant_id="t", record_id="r")
    assert sb.open_stored_secret(bound, kind="ticketing_connection", tenant_id="t", record_id="r") == "x"


def test_undecryptable_token_fails_closed() -> None:
    other = Fernet.generate_key().decode("ascii")
    with pytest.raises(cc.ConnectionSecretError):
        sb.open_stored_secret(legacy_fernet(other, "x"), kind="cloud_connection", tenant_id="t", record_id="r")
    with pytest.raises(cc.ConnectionSecretError):
        sb.open_stored_secret("v2:not-base64!!", kind="cloud_connection", tenant_id="t", record_id="r")
