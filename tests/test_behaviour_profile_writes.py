"""Repeated identical gateway observations must not rewrite the stored profile."""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from agent_bom.api.behaviour_profile_store import (
    LAST_SEEN_WRITE_WINDOW,
    InMemoryBehaviourProfileStore,
    SqlBehaviourProfileStore,
)
from agent_bom.api.storage.sql import SQLiteBackend
from tests.test_behaviour_profiles import observation

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class _RecordingBackend:
    """Delegate to a real backend while recording every statement and write transaction."""

    def __init__(self, inner):
        self._inner = inner
        self.dialect = inner.dialect
        self.statements: list[str] = []
        self.write_transactions = 0

    def bootstrap(self, *args, **kwargs):
        return self._inner.bootstrap(*args, **kwargs)

    @contextmanager
    def transaction(self, *, read_only: bool = False, all_tenants: bool = False):
        if not read_only:
            self.write_transactions += 1
        with self._inner.transaction(read_only=read_only, all_tenants=all_tenants) as tx:
            recorder = self

            class _Session:
                def execute(self, sql, params=()):
                    recorder.statements.append(sql)
                    return tx.execute(sql, params)

            yield _Session()

    def updates(self) -> int:
        return sum(1 for sql in self.statements if sql.lstrip().upper().startswith("UPDATE"))

    def reset(self) -> None:
        self.statements.clear()
        self.write_transactions = 0


@pytest.fixture
def recording(tmp_path):
    backend = _RecordingBackend(SQLiteBackend(str(tmp_path / "profiles.db")))
    return backend, SqlBehaviourProfileStore(backend)


def _at(delta: timedelta):
    return observation(observed_at=(T0 + delta).isoformat())


def _stored_last_seen(store) -> str:
    return store.get("tenant-a", "managed-1", "account-a")["observations"][0]["last_seen"]


def test_window_is_a_bounded_positive_debounce():
    assert timedelta(0) < LAST_SEEN_WRITE_WINDOW <= timedelta(minutes=5)


def test_repeated_identical_observation_inside_window_takes_no_write_lock_and_issues_no_update(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))
    backend.reset()

    profile, alerts = store.record(_at(LAST_SEEN_WRITE_WINDOW - timedelta(seconds=1)))

    assert backend.updates() == 0
    assert backend.write_transactions == 0
    assert not any("FOR UPDATE" in sql or sql.lstrip().upper().startswith("INSERT") for sql in backend.statements)
    assert alerts == []
    assert len(profile["observations"]) == 1
    assert _stored_last_seen(store) == T0.isoformat()


def test_new_observation_is_persisted_immediately(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))
    backend.reset()

    profile, _ = store.record(replace(_at(timedelta(seconds=1)), tool="write"))

    assert backend.updates() == 1
    assert [item["tool"] for item in store.get("tenant-a", "managed-1", "account-a")["observations"]] == ["read", "write"]
    assert len(profile["observations"]) == 2


def test_repeat_outside_window_advances_persisted_last_seen(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))
    store.record(_at(timedelta(seconds=10)))
    backend.reset()

    later = LAST_SEEN_WRITE_WINDOW
    store.record(_at(later))

    assert backend.updates() == 1
    assert _stored_last_seen(store) == (T0 + later).isoformat()


def test_earlier_first_seen_is_material_even_inside_window(recording):
    backend, store = recording
    store.record(_at(timedelta(seconds=5)))
    backend.reset()

    store.record(_at(timedelta(0)))

    assert backend.updates() == 1
    assert store.get("tenant-a", "managed-1", "account-a")["observations"][0]["first_seen"] == T0.isoformat()


def test_skipped_write_still_returns_drift_alerts(recording):
    backend, store = recording
    outside = observation(credential_reference="connection:other", observed_at=T0.isoformat())
    _, first_alerts = store.record(outside)
    backend.reset()

    profile, alerts = store.record(replace(outside, observed_at=(T0 + timedelta(seconds=1)).isoformat()))

    assert backend.updates() == 0
    assert alerts == first_alerts
    assert [alert["type"] for alert in alerts] == ["credential_outside_binding"]
    assert profile["alerts"] == store.get("tenant-a", "managed-1", "account-a")["alerts"]


def test_novel_upstream_alert_and_record_still_persist(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))
    backend.reset()

    _, alerts = store.record(replace(_at(timedelta(seconds=1)), upstream_id="upstream-b"))

    assert backend.updates() == 1
    assert [alert["type"] for alert in alerts] == ["novel_upstream"]
    assert len(store.get("tenant-a", "managed-1", "account-a")["alerts"]) == 1


def test_skip_check_is_scoped_to_tenant_identity_and_issuer(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))
    backend.reset()

    other = replace(_at(timedelta(seconds=1)), tenant_id="tenant-b")
    store.record(other)

    assert backend.updates() == 1
    assert len(store.get("tenant-b", "managed-1", "account-a")["observations"]) == 1


def test_storage_failure_on_the_read_path_still_raises(recording):
    backend, store = recording
    store.record(_at(timedelta(0)))

    @contextmanager
    def broken(**_kwargs):
        raise RuntimeError("database unavailable")
        yield  # pragma: no cover

    backend.transaction = broken
    with pytest.raises(RuntimeError):
        store.record(_at(timedelta(seconds=1)))


def test_corrupt_stored_profile_is_rejected_on_the_skip_path(recording):
    backend, store = recording
    profile, _ = store.record(_at(timedelta(0)))
    profile["tenant_id"] = "other-tenant"
    with backend.transaction() as tx:
        tx.execute("UPDATE runtime_behaviour_profiles SET data = ? WHERE tenant_id = ?", (json.dumps(profile), "tenant-a"))
    with pytest.raises(ValueError):
        store.record(_at(timedelta(seconds=1)))


def test_in_memory_store_uses_the_same_window():
    store = InMemoryBehaviourProfileStore()
    store.record(_at(timedelta(0)))
    stored = store.rows[("tenant-a", "managed-1", "account-a")]

    store.record(_at(LAST_SEEN_WRITE_WINDOW - timedelta(seconds=1)))
    assert store.rows[("tenant-a", "managed-1", "account-a")] is stored
    assert _stored_last_seen(store) == T0.isoformat()

    store.record(_at(LAST_SEEN_WRITE_WINDOW))
    assert _stored_last_seen(store) == (T0 + LAST_SEEN_WRITE_WINDOW).isoformat()

    store.record(replace(_at(timedelta(seconds=2)), tool="write"))
    assert [item["tool"] for item in store.get("tenant-a", "managed-1", "account-a")["observations"]] == ["read", "write"]
