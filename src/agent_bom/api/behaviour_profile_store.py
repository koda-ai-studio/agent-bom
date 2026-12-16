"""Atomic tenant/issuer-scoped behaviour profiles on SQLite or Postgres."""

from __future__ import annotations

import json
import threading
from typing import Protocol

from agent_bom.api.storage.behaviour_profile_schema import BEHAVIOUR_PROFILE_DDL
from agent_bom.api.storage.sql import PostgresBackend, SqlBackend, SQLiteBackend, require_tenant_id
from agent_bom.runtime.behaviour_profile.models import (
    LAST_SEEN_WRITE_WINDOW,
    Observation,
    bounded,
    empty_profile,
    fold,
    needs_write,
    validate_scope,
)
from agent_bom.storage.base import BackendKind
from agent_bom.storage.factory import resolve_backend

_SELECT = "SELECT data FROM runtime_behaviour_profiles WHERE tenant_id = ? AND identity_id = ? AND issuer = ?"
__all__ = [
    "LAST_SEEN_WRITE_WINDOW",
    "BehaviourProfileStore",
    "InMemoryBehaviourProfileStore",
    "SqlBehaviourProfileStore",
    "get_behaviour_profile_store",
    "set_behaviour_profile_store",
]

_SELECT_LOCKED = "SELECT data FROM runtime_behaviour_profiles WHERE tenant_id = ? AND identity_id = ? AND issuer = ? FOR UPDATE"


class BehaviourProfileStore(Protocol):
    durable: bool

    def get(self, tenant_id: str, identity_id: str, issuer: str) -> dict:
        pass

    def record(self, observation: Observation) -> tuple[dict, list[dict]]:
        pass


class SqlBehaviourProfileStore:
    durable = True

    def __init__(self, backend: SqlBackend):
        self.backend = backend
        backend.bootstrap(
            "runtime_behaviour_profiles",
            {"sqlite": (BEHAVIOUR_PROFILE_DDL,), "postgres": (BEHAVIOUR_PROFILE_DDL,)},
            rls_table="runtime_behaviour_profiles",
        )

    def get(self, tenant_id: str, identity_id: str, issuer: str) -> dict:
        scope = (require_tenant_id(tenant_id), bounded(identity_id), bounded(issuer))
        with self.backend.transaction(read_only=True) as tx:
            row = tx.execute(_SELECT, scope).fetchone()
        return validate_scope(json.loads(row[0]), scope) if row else empty_profile(*scope)

    def record(self, observation: Observation) -> tuple[dict, list[dict]]:
        scope = observation.scope
        require_tenant_id(scope[0])
        # Observations are only ever added, so a fold that changes nothing
        # material against a snapshot is already durable: skip the row lock.
        with self.backend.transaction(read_only=True) as tx:
            row = tx.execute(_SELECT, scope).fetchone()
        if row is not None:
            stored = validate_scope(json.loads(row[0]), scope)
            profile, alerts = fold(stored, observation)
            if not needs_write(stored, profile):
                return profile, alerts
        with self.backend.transaction() as tx:
            # The insert takes SQLite's writer lock before reading; Postgres
            # additionally locks the existing row to serialize concurrent folds.
            tx.execute(
                "INSERT INTO runtime_behaviour_profiles (tenant_id, identity_id, issuer, data) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (tenant_id, identity_id, issuer) DO NOTHING",
                (*scope, json.dumps(empty_profile(*scope))),
            )
            row = tx.execute(_SELECT_LOCKED if self.backend.dialect == "postgres" else _SELECT, scope).fetchone()
            if row is None:
                raise ValueError("Behaviour profile is unavailable in the current tenant context")
            stored = json.loads(row[0])
            profile, alerts = fold(stored, observation)
            if needs_write(stored, profile):
                tx.execute(
                    "UPDATE runtime_behaviour_profiles SET data = ? WHERE tenant_id = ? AND identity_id = ? AND issuer = ?",
                    (json.dumps(profile, sort_keys=True), *scope),
                )
        return profile, alerts


class InMemoryBehaviourProfileStore:
    durable = False

    def __init__(self):
        self.rows: dict[tuple[str, str, str], dict] = {}
        self.lock = threading.Lock()

    def get(self, tenant_id: str, identity_id: str, issuer: str) -> dict:
        empty = empty_profile(tenant_id, identity_id, issuer)
        with self.lock:
            return json.loads(json.dumps(self.rows.get((tenant_id, identity_id, issuer), empty)))

    def record(self, observation: Observation) -> tuple[dict, list[dict]]:
        with self.lock:
            stored = self.rows.get(observation.scope)
            profile, alerts = fold(stored or empty_profile(*observation.scope), observation)
            if stored is None or needs_write(stored, profile):
                self.rows[observation.scope] = profile
            return json.loads(json.dumps(profile)), alerts


_STORE: BehaviourProfileStore | None = None
_LOCK = threading.Lock()


def get_behaviour_profile_store() -> BehaviourProfileStore:
    global _STORE
    with _LOCK:
        if _STORE is None:
            selection = resolve_backend(mode="durable")
            if selection.backend is BackendKind.POSTGRES:
                _STORE = SqlBehaviourProfileStore(PostgresBackend())
            elif selection.backend is BackendKind.SQLITE:
                _STORE = SqlBehaviourProfileStore(SQLiteBackend(selection.sqlite_path or ""))
            else:
                _STORE = InMemoryBehaviourProfileStore()
        return _STORE


def set_behaviour_profile_store(store: BehaviourProfileStore | None) -> None:
    global _STORE
    with _LOCK:
        _STORE = store
