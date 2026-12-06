"""A test that boots ``serve`` on loopback must not leave a sealing key for the next test."""

from __future__ import annotations

import os

from agent_bom.api import connection_crypto
from agent_bom.cli._server import _maybe_seed_local_connection_key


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
