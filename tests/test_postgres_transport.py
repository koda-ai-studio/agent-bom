"""Bound established connection loss, including the autocommit fence."""

import sys
from types import SimpleNamespace

import pytest

from agent_bom.api import postgres_common


@pytest.mark.parametrize("autocommit", [True, False])
@pytest.mark.parametrize("query", ["", "?keepalives_idle=42&tcp_user_timeout=7000"])
def test_transport_defaults_preserve_operator_options(monkeypatch, autocommit, query):
    options = {}
    monkeypatch.setitem(sys.modules, "psycopg_pool", SimpleNamespace(ConnectionPool=lambda **kw: options.update(kw)))
    monkeypatch.setenv("AGENT_BOM_POSTGRES_URL", "postgresql://agent@localhost/test" + query)
    postgres_common._new_application_pool(min_size=1, max_size=2, autocommit=autocommit)
    kwargs = options["kwargs"]
    assert kwargs["keepalives_interval"] == 3
    assert kwargs["keepalives_count"] == 3
    if query:
        assert "keepalives_idle" not in kwargs and "tcp_user_timeout" not in kwargs
        assert options["conninfo"].endswith(query)
    else:
        assert kwargs["keepalives_idle"] == 10
        assert kwargs["tcp_user_timeout"] == 15000


def test_service_files_and_explicit_zero_are_respected():
    from agent_bom.api.postgres_transport import connection_options

    assert connection_options("postgresql://localhost/test?service=cluster", 0, None) == {}
    options = connection_options("postgresql://localhost/test?tcp_user_timeout=0&keepalives=0", 0, None)
    assert "tcp_user_timeout" not in options and "keepalives" not in options


def test_checkout_limits_reconnect_backoff_on_current_pools():
    from agent_bom.api.postgres_session_pipeline import checkout_options

    def probe(conn):
        return None

    options = checkout_options(SimpleNamespace(check_connection=probe))
    assert options == {"check": probe, "reconnect_timeout": 15}
    assert checkout_options(object()) == {}
