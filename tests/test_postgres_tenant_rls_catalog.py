"""Every tenant table in a migrated database forces row-level security.

The static DDL guard in ``test_postgres_schema_authority.py`` cannot see some
tables' isolation; this reads the live catalog instead, so a tenant table that
ships without FORCE ROW LEVEL SECURITY and a policy fails here whatever created
it. Partitions are checked too: a query that names a partition directly does
not apply the parent's policy.
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("AGENT_BOM_POSTGRES_URL"), reason="requires a migrated Postgres")

_UNPROTECTED_TENANT_TABLES = """
SELECT c.relname
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p')
  AND EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attname IN ('tenant_id', 'team_id') AND NOT a.attisdropped
  )
  AND NOT (
    c.relrowsecurity
    AND c.relforcerowsecurity
    AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
  )
ORDER BY c.relname
"""

_TENANT_TABLE_COUNT = """
SELECT count(*)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p')
  AND EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attname IN ('tenant_id', 'team_id') AND NOT a.attisdropped
  )
"""


def _connect():
    import psycopg

    from agent_bom.api.postgres_common import resolve_postgres_secret, resolve_postgres_url

    password = resolve_postgres_secret()
    return psycopg.connect(resolve_postgres_url(), **({"password": password} if password is not None else {}))


def test_every_tenant_table_and_partition_forces_row_level_security() -> None:
    with _connect() as conn:
        tenant_tables = conn.execute(_TENANT_TABLE_COUNT).fetchone()[0]
        unprotected = [row[0] for row in conn.execute(_UNPROTECTED_TENANT_TABLES).fetchall()]
    assert tenant_tables > 100, "the catalog query no longer sees the migrated schema"
    assert unprotected == []
