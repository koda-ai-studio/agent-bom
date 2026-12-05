"""AES-256-GCM v2 envelope for stored secrets, with legacy Fernet reads."""

from __future__ import annotations

import base64
import logging
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet

from agent_bom.api import connection_crypto as cc


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    key = Fernet.generate_key().decode("ascii")
    for name in (cc.CONNECTIONS_KEY_ENV, cc.CONNECTIONS_KEY_PROVIDER_ENV, cc.CONNECTIONS_KEY_REF_ENV):
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.delenv(cc.CONNECTIONS_KEY_PROVIDER_ENV, raising=False)
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, key)
    cc.reset_key_cache()
    yield key
    cc.reset_key_cache()


def _raw(token: str) -> bytes:
    assert token.startswith(cc.V2_PREFIX)
    return base64.urlsafe_b64decode(token[len(cc.V2_PREFIX) :])


def test_new_writes_use_v2_and_round_trip() -> None:
    token = cc.encrypt_secret("value-123", tenant_id="tenant-a", record_id="conn-1")

    raw = _raw(token)
    assert len(raw) == 12 + len("value-123") + 16
    assert b"value-123" not in raw
    assert cc.decrypt_secret(token, tenant_id="tenant-a", record_id="conn-1") == "value-123"


def test_legacy_fernet_token_still_decrypts(_key: str) -> None:
    legacy = Fernet(_key.encode("ascii")).encrypt(b"legacy-secret").decode("ascii")

    assert cc.decrypt_secret(legacy) == "legacy-secret"
    # Legacy tokens carry no associated data, so a caller's context does not block them.
    assert cc.decrypt_secret(legacy, tenant_id="tenant-a", record_id="conn-1") == "legacy-secret"


@pytest.mark.parametrize(
    ("tenant_id", "record_id"),
    [("tenant-b", "conn-1"), ("tenant-a", "conn-2"), ("", ""), ("tenant-a", ""), ("tenant-aconn-1", "")],
)
def test_wrong_tenant_or_record_fails(tenant_id: str, record_id: str) -> None:
    token = cc.encrypt_secret("value-123", tenant_id="tenant-a", record_id="conn-1")

    with pytest.raises(cc.ConnectionSecretError) as excinfo:
        cc.decrypt_secret(token, tenant_id=tenant_id, record_id=record_id)
    assert "value-123" not in str(excinfo.value)


def test_tampered_ciphertext_fails() -> None:
    raw = bytearray(_raw(cc.encrypt_secret("value-123", tenant_id="tenant-test", record_id="row-test")))
    raw[-1] ^= 0x01
    forged = cc.V2_PREFIX + base64.urlsafe_b64encode(bytes(raw)).decode("ascii")

    with pytest.raises(cc.ConnectionSecretError):
        cc.decrypt_secret(forged, tenant_id="tenant-test", record_id="row-test")


def test_truncated_or_malformed_v2_token_fails() -> None:
    for forged in (cc.V2_PREFIX, cc.V2_PREFIX + "!!!", cc.V2_PREFIX + base64.urlsafe_b64encode(b"x" * 20).decode()):
        with pytest.raises(cc.ConnectionSecretError):
            cc.decrypt_secret(forged)


def test_nonce_never_repeats_across_1000_encryptions() -> None:
    nonces = {_raw(cc.encrypt_secret("same-plaintext", tenant_id="t", record_id="r"))[:12] for _ in range(1000)}

    assert len(nonces) == 1000


def test_v2_key_is_derived_not_the_fernet_key(_key: str) -> None:
    derived = cc._aead_keys()[0]
    fernet_raw = base64.urlsafe_b64decode(_key)

    assert len(derived) == 32
    assert derived != fernet_raw


def test_rotation_v2_written_under_old_primary_decrypts_after_rotation(monkeypatch: pytest.MonkeyPatch, _key: str) -> None:
    token = cc.encrypt_secret("ext-id", tenant_id="t", record_id="r")
    new_key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, f"{new_key},{_key}")
    cc.reset_key_cache()

    assert cc.decrypt_secret(token, tenant_id="t", record_id="r") == "ext-id"

    monkeypatch.setenv(cc.CONNECTIONS_KEY_ENV, new_key)
    cc.reset_key_cache()
    with pytest.raises(cc.ConnectionSecretError):
        cc.decrypt_secret(token, tenant_id="t", record_id="r")


def test_needs_reencrypt_flags_only_legacy(_key: str) -> None:
    legacy = Fernet(_key.encode("ascii")).encrypt(b"x").decode("ascii")

    assert cc.needs_reencrypt(legacy) is True
    assert cc.needs_reencrypt(cc.encrypt_secret("x", tenant_id="tenant-test", record_id="row-test")) is False


def test_no_key_or_plaintext_in_logs(caplog: pytest.LogCaptureFixture, _key: str) -> None:
    caplog.set_level(logging.DEBUG)
    token = cc.encrypt_secret("plaintext-canary-7d1", tenant_id="t", record_id="r")
    cc.decrypt_secret(token, tenant_id="t", record_id="r")
    with pytest.raises(cc.ConnectionSecretError):
        cc.decrypt_secret(token, tenant_id="other", record_id="r")

    for record in caplog.records:
        message = record.getMessage()
        assert "plaintext-canary-7d1" not in message
        assert _key not in message
        assert base64.urlsafe_b64encode(cc._aead_keys()[0]).decode() not in message
