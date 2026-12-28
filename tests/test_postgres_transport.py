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


@pytest.mark.parametrize("loss", ["setup", "always", "statement", "commit", "configuration"])
def test_only_broken_session_setup_can_be_retried(monkeypatch, loss):
    from contextlib import contextmanager

    sessions = []
    statements = []
    prepared = []

    @contextmanager
    def connection():
        conn = SimpleNamespace(broken=False)
        sessions.append(conn)
        yield conn
        if loss == "commit":
            conn.broken = True
            raise ConnectionError("lost commit confirmation")

    def prepare(conn, *, repeatable_read):
        prepared.append((postgres_common._current_tenant.get(), repeatable_read))
        if loss == "configuration":
            raise ValueError("invalid session option")
        if loss == "always" or (loss == "setup" and len(sessions) == 1):
            conn.broken = True
            raise ConnectionError("session closed during setup")

    def run():
        with postgres_common._tenant_connection(SimpleNamespace(connection=connection), repeatable_read=True) as conn:
            statements.append(conn)
            if loss == "statement":
                conn.broken = True
                raise ConnectionError("lost response")

    monkeypatch.setattr(postgres_common, "_apply_tenant_session", prepare)
    tenant = postgres_common.set_current_tenant("tenant-a")
    try:
        if loss == "setup":
            run()
        else:
            with pytest.raises(ValueError if loss == "configuration" else ConnectionError):
                run()
    finally:
        postgres_common.reset_current_tenant(tenant)
    assert prepared == [("tenant-a", True)] * (2 if loss in {"setup", "always"} else 1)
    assert statements == ([] if loss in {"always", "configuration"} else [sessions[-1]])


@pytest.mark.parametrize(("minimum", "maximum", "expected"), [(5, 2, (2, 2)), (1, 3, (1, 3)), (5, 0, (1, 1))])
def test_pool_never_raises_configured_connection_budget(monkeypatch, minimum, maximum, expected):
    monkeypatch.setattr(postgres_common, "_pool", None)
    monkeypatch.setattr(postgres_common, "POSTGRES_POOL_MIN_SIZE", minimum)
    monkeypatch.setattr(postgres_common, "POSTGRES_POOL_MAX_SIZE", maximum)
    monkeypatch.setattr(postgres_common, "_guard_rls_capable_role", lambda pool: None)
    monkeypatch.setattr(postgres_common, "_new_application_pool", lambda min_size, max_size: (min_size, max_size))
    assert postgres_common._get_pool() == expected


def test_graph_imports_share_admission_before_pool_checkout(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event

    from agent_bom.api import postgres_graph

    class Pool:
        max_size = 2

    pool = Pool()
    first, second, release = Event(), Event(), Event()

    @contextmanager
    def checkout(candidate):
        assert candidate is pool
        (second if first.is_set() else first).set()
        assert release.wait(4)
        raise ConnectionError
        yield

    def save():
        store = postgres_graph.PostgresGraphStore(pool=pool)
        with pytest.raises(ConnectionError):
            store.save_graph_streaming(scan_id="one", nodes=[], edges=[])

    monkeypatch.setattr(postgres_graph, "_tenant_connection", checkout)
    monkeypatch.setattr(postgres_graph.PostgresGraphStore, "_init_tables", lambda self: None)
    with ThreadPoolExecutor(max_workers=2) as workers:
        a = workers.submit(save)
        assert first.wait(2)
        b = workers.submit(save)
        try:
            assert not second.wait(0.3)
        finally:
            release.set()
        a.result()
        b.result()
        assert second.is_set()
