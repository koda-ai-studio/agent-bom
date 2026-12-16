"""Real Postgres RLS and concurrent profile updates, also exercised in CI."""

import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from agent_bom.api.behaviour_profile_store import SqlBehaviourProfileStore
from agent_bom.api.postgres_common import _new_application_pool, reset_current_tenant, set_current_tenant
from agent_bom.api.storage.sql import PostgresBackend
from tests.test_behaviour_profiles import observation

pytestmark = pytest.mark.skipif(not os.environ.get("AGENT_BOM_POSTGRES_URL"), reason="AGENT_BOM_POSTGRES_URL required")


def test_real_postgres_profiles_isolate_tenants_and_preserve_concurrent_updates():
    import psycopg

    tenant = "behaviour-" + uuid4().hex
    other = tenant + "-other"
    pool = _new_application_pool(min_size=1, max_size=4)
    backend = PostgresBackend(pool)
    store = SqlBehaviourProfileStore(backend)

    def record(number):
        token = set_current_tenant(tenant)
        try:
            store.record(observation(tenant_id=tenant, tool=f"tool-{number}"))
        finally:
            reset_current_tenant(token)

    try:
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(record, range(12)))
        token = set_current_tenant(tenant)
        try:
            assert len(store.get(tenant, "managed-1", "account-a")["observations"]) == 12
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                store.record(observation(tenant_id=other))
        finally:
            reset_current_tenant(token)
        token = set_current_tenant(other)
        try:
            assert store.get(tenant, "managed-1", "account-a")["observations"] == []
            store.record(observation(tenant_id=other))
            assert len(store.get(other, "managed-1", "account-a")["observations"]) == 1
        finally:
            reset_current_tenant(token)
    finally:
        for scope in (tenant, other):
            token = set_current_tenant(scope)
            try:
                with backend.transaction() as tx:
                    tx.execute("DELETE FROM runtime_behaviour_profiles WHERE tenant_id = ?", (scope,))
            finally:
                reset_current_tenant(token)
        pool.close()


def test_real_postgres_repeat_inside_window_skips_row_lock_and_update():
    from datetime import timedelta

    from tests.test_behaviour_profile_writes import T0, _RecordingBackend

    tenant = "behaviour-" + uuid4().hex
    pool = _new_application_pool(min_size=1, max_size=2)
    backend = _RecordingBackend(PostgresBackend(pool))
    store = SqlBehaviourProfileStore(backend)
    token = set_current_tenant(tenant)
    try:
        store.record(observation(tenant_id=tenant, observed_at=T0.isoformat()))
        backend.reset()
        store.record(observation(tenant_id=tenant, observed_at=(T0 + timedelta(seconds=1)).isoformat()))
        assert backend.updates() == 0
        assert backend.write_transactions == 0
        store.record(observation(tenant_id=tenant, tool="write", observed_at=(T0 + timedelta(seconds=2)).isoformat()))
        assert backend.updates() == 1
        assert [item["tool"] for item in store.get(tenant, "managed-1", "account-a")["observations"]] == ["read", "write"]
    finally:
        with backend.transaction() as tx:
            tx.execute("DELETE FROM runtime_behaviour_profiles WHERE tenant_id = ?", (tenant,))
        reset_current_tenant(token)
        pool.close()
