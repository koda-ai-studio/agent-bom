"""A test that boots ``serve`` on loopback must not leave a sealing key for the next test."""

from __future__ import annotations

import os

import pytest
from cryptography.fernet import Fernet

from agent_bom.api import connection_crypto
from agent_bom.cli._server import _maybe_seed_local_connection_key
from tests.conftest import _CONNECTIONS_KEY_ENVS, _restore_connections_key_env


def test_loopback_boot_seeds_a_key_file_into_the_process_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    for name in ("AGENT_BOM_CONNECTIONS_KEY", "AGENT_BOM_NO_AUTO_CONNECTIONS_KEY", "AGENT_BOM_CONNECTIONS_KEY_PROVIDER"):
        monkeypatch.delenv(name, raising=False)
    connection_crypto.reset_key_cache()
    # Not monkeypatched: this is the leak the suite-wide fixture must undo.
    os.environ.pop("AGENT_BOM_CONNECTIONS_KEY_FILE", None)
    assert _maybe_seed_local_connection_key(host="127.0.0.1", allow_insecure_no_auth=False)
    assert os.environ["AGENT_BOM_CONNECTIONS_KEY_FILE"].startswith(str(tmp_path))
    assert connection_crypto.connections_key_configured()


def test_the_next_test_starts_without_that_key():
    assert "AGENT_BOM_CONNECTIONS_KEY_FILE" not in os.environ
    assert not connection_crypto.connections_key_configured()


@pytest.mark.parametrize("restore_environment_first", [True, False])
def test_key_cleanup_clears_resolved_material_even_after_environment_undo(monkeypatch, restore_environment_first):
    for name in _CONNECTIONS_KEY_ENVS:
        monkeypatch.delenv(name, raising=False)
    connection_crypto.reset_key_cache()
    cleanup = _restore_connections_key_env.__wrapped__()
    next(cleanup)
    try:
        with monkeypatch.context() as key_env:
            key_env.setenv("AGENT_BOM_CONNECTIONS_KEY", Fernet.generate_key().decode())
            connection_crypto.encrypt_secret("example", tenant_id="test", record_id="test")
            if restore_environment_first:
                key_env.undo()
            assert connection_crypto.connections_key_configured()
            with pytest.raises(StopIteration):
                next(cleanup)
            assert not connection_crypto.connections_key_configured()
    finally:
        cleanup.close()
        connection_crypto.reset_key_cache()
