"""SQLite and Postgres row access for stored-secret re-encryption.

Table and column names come only from the static ``TARGETS`` list; every value
is a bound parameter. Every query is scoped to one tenant except the tenant
listing itself. On Postgres all access goes through the dedicated maintenance
role inside one ``bypass_tenant_rls()`` scope opened by :func:`postgres_session`,
and each tenant's statements also set that tenant as the session tenant.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from agent_bom.api.postgres_common import (
    _maintenance_connection,
    bypass_tenant_rls,
    reset_current_tenant,
    set_current_tenant,
)
from agent_bom.api.stored_secrets.targets import SecretTarget


class SQLiteSecretRows:
    """Row access over the single-node SQLite control-plane database."""

    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path, timeout=30, isolation_level=None)

    def close(self) -> None:
        self._conn.close()

    def has_table(self, target: SecretTarget) -> bool:
        row = self._conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (target.table,)).fetchone()
        return row is not None

    def tenants(self, target: SecretTarget, *, after: str, limit: int) -> list[str]:
        sql = f"SELECT DISTINCT tenant_id FROM {target.table} WHERE tenant_id > ? ORDER BY tenant_id LIMIT ?"  # nosec B608 - static target names
        return [str(row[0]) for row in self._conn.execute(sql, (after, limit)).fetchall()]

    def rows(self, target: SecretTarget, tenant_id: str, *, after: str, limit: int) -> list[tuple[str, str]]:
        sql = (
            f"SELECT {target.id_column}, {target.column} FROM {target.table} "  # nosec B608 - static target names
            f"WHERE tenant_id = ? AND {target.id_column} > ? ORDER BY {target.id_column} LIMIT ?"
        )
        return [(str(row[0]), row[1] or "") for row in self._conn.execute(sql, (tenant_id, after, limit)).fetchall()]

    def swap(self, target: SecretTarget, tenant_id: str, changes: list[tuple[str, str, str]]) -> int:
        sql = (
            f"UPDATE {target.table} SET {target.column} = ? "  # nosec B608 - static target names
            f"WHERE tenant_id = ? AND {target.id_column} = ? AND {target.column} = ?"
        )
        changed = 0
        with self._conn:  # commits the batch, or rolls it back on any error
            self._conn.execute("BEGIN IMMEDIATE")
            for record_id, old, new in changes:
                changed += self._conn.execute(sql, (new, tenant_id, record_id, old)).rowcount
        return changed


@contextmanager
def postgres_session() -> Iterator[None]:
    """One audited maintenance-bypass scope for the whole run."""
    with bypass_tenant_rls():
        yield


class PostgresSecretRows:
    """Row access through the maintenance pool; use inside :func:`postgres_session`."""

    def __init__(self, pool: Any = None) -> None:
        self._pool = pool
        self._json_columns: dict[str, bool] = {}

    @contextmanager
    def _connection(self, tenant_id: str | None = None) -> Iterator[Any]:
        token = set_current_tenant(tenant_id) if tenant_id else None
        try:
            with _maintenance_connection(self._pool) as conn:
                yield conn
        finally:
            if token is not None:
                reset_current_tenant(token)

    def has_table(self, target: SecretTarget) -> bool:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = %s AND column_name = %s",
                (target.table, target.column),
            ).fetchone()
        if row is None:
            return False
        self._json_columns[target.table] = str(row[0]).lower() in {"json", "jsonb"}
        return True

    def tenants(self, target: SecretTarget, *, after: str, limit: int) -> list[str]:
        from psycopg import sql

        query = sql.SQL("SELECT DISTINCT tenant_id FROM {} WHERE tenant_id > %s ORDER BY tenant_id LIMIT %s").format(
            sql.Identifier(target.table)
        )
        with self._connection() as conn:
            return [str(row[0]) for row in conn.execute(query, (after, limit)).fetchall()]

    def rows(self, target: SecretTarget, tenant_id: str, *, after: str, limit: int) -> list[tuple[str, str]]:
        from psycopg import sql

        query = sql.SQL("SELECT {id}, {col}::text FROM {table} WHERE tenant_id = %s AND {id} > %s ORDER BY {id} LIMIT %s").format(
            id=sql.Identifier(target.id_column), col=sql.Identifier(target.column), table=sql.Identifier(target.table)
        )
        with self._connection(tenant_id) as conn:
            return [(str(row[0]), row[1] or "") for row in conn.execute(query, (tenant_id, after, limit)).fetchall()]

    def swap(self, target: SecretTarget, tenant_id: str, changes: list[tuple[str, str, str]]) -> int:
        from psycopg import sql

        cast = sql.SQL("::jsonb") if self._json_columns.get(target.table) else sql.SQL("")
        query = sql.SQL("UPDATE {table} SET {col} = %s{cast} WHERE tenant_id = %s AND {id} = %s AND {col}::text = %s").format(
            table=sql.Identifier(target.table), col=sql.Identifier(target.column), id=sql.Identifier(target.id_column), cast=cast
        )
        changed = 0
        with self._connection(tenant_id) as conn:
            for record_id, old, new in changes:
                changed += conn.execute(query, (new, tenant_id, record_id, old)).rowcount
            conn.commit()
        return changed
