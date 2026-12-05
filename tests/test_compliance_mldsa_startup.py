"""An ML-DSA-65 compliance key without a usable Ed25519 key is a configuration error at startup."""

from __future__ import annotations

from typing import Any

import pytest

from agent_bom.api import compliance_signing
from tests.test_hybrid_signing import _ED_ENV, _PQ_ENV, keys  # noqa: F401 - pytest fixture


def test_pq_key_without_ed25519_fails_closed(monkeypatch: pytest.MonkeyPatch, keys: Any) -> None:  # noqa: F811
    monkeypatch.delenv(_ED_ENV)
    compliance_signing.reset_signer_cache_for_tests()

    with pytest.raises(compliance_signing.ComplianceSigningConfigError) as excinfo:
        compliance_signing.validate_compliance_signing_config()
    message = str(excinfo.value)
    assert _PQ_ENV in message and _ED_ENV in message
    assert "PRIVATE KEY" not in message


def test_pq_key_with_unparsable_ed25519_fails_closed(monkeypatch: pytest.MonkeyPatch, keys: Any) -> None:  # noqa: F811
    monkeypatch.setenv(_ED_ENV, "not-a-pem")
    compliance_signing.reset_signer_cache_for_tests()

    with pytest.raises(compliance_signing.ComplianceSigningConfigError):
        compliance_signing.validate_compliance_signing_config()


@pytest.mark.parametrize("unset", [(), (_PQ_ENV,), (_ED_ENV, _PQ_ENV)])
def test_supported_combinations_start(monkeypatch: pytest.MonkeyPatch, keys: Any, unset: tuple[str, ...]) -> None:  # noqa: F811
    for name in unset:
        monkeypatch.delenv(name)
    compliance_signing.reset_signer_cache_for_tests()

    compliance_signing.validate_compliance_signing_config()


def test_api_startup_refuses_the_misconfiguration(monkeypatch: pytest.MonkeyPatch, keys: Any) -> None:  # noqa: F811
    from starlette.testclient import TestClient

    from agent_bom.api.server import app

    monkeypatch.delenv(_ED_ENV)
    compliance_signing.reset_signer_cache_for_tests()

    with pytest.raises(compliance_signing.ComplianceSigningConfigError):
        with TestClient(app):
            pass
