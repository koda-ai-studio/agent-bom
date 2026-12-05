"""The audit ledger is append-only in the application and tamper-evident in the database.

No code path edits or deletes ``audit_log`` rows; a change made directly in the
database (an edited row, a deleted row in the middle, a cut tail) fails
``verify_integrity`` on SQLite and on a live Postgres.
"""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

import pytest

from agent_bom.api.audit_log import AuditEntry, SQLiteAuditLog

ROOT = Path(__file__).resolve().parents[1]
N = 5

# The one reviewed statement: a schema migration that fills the tenant column
# from details, which the hash chain already covers.
_REVIEWED_MUTATIONS = {
    ("src/agent_bom/api/audit_log.py", "UPDATE audit_log SET tenant_id"),
}
_MUTATION = re.compile(r"\b(UPDATE\s+audit_log\b[^\"']*|DELETE\s+FROM\s+audit_log\b[^\"']*|TRUNCATE\s+(?:TABLE\s+)?audit_log\b)", re.I)


def test_no_code_path_edits_or_deletes_audit_rows() -> None:
    found: set[tuple[str, str]] = set()
    for path in (ROOT / "src").rglob("*.py"):
        for match in _MUTATION.finditer(path.read_text(encoding="utf-8")):
            statement = " ".join(match.group(1).split())
            reviewed = next((prefix for file, prefix in _REVIEWED_MUTATIONS if statement.startswith(prefix)), statement)
            found.add((str(path.relative_to(ROOT)), reviewed))
    assert found == _REVIEWED_MUTATIONS


# ── SQLite ────────────────────────────────────────────────────────────────


def _sqlite_chain(tmp_path: Path, tenant: str) -> tuple[SQLiteAuditLog, list[str]]:
    log = SQLiteAuditLog(str(tmp_path / "audit.db"))
    for i in range(N):
        log.append(AuditEntry(action="scan", actor="w", resource=f"pkg-{i}", details={"tenant_id": tenant}))
    ids = [row[0] for row in log._conn.execute("SELECT entry_id FROM audit_log WHERE tenant_id = ? ORDER BY rowid", (tenant,))]
    assert log.verify_integrity(tenant_id=tenant) == (N, 0)
    return log, ids


_SQLITE_TAMPER = {
    "edited row": "UPDATE audit_log SET resource = 'pkg-x' WHERE entry_id = ?",
    "deleted middle row": "DELETE FROM audit_log WHERE entry_id = ?",
}


@pytest.mark.parametrize("change", sorted(_SQLITE_TAMPER))
def test_sqlite_direct_change_to_a_middle_row_is_detected(tmp_path, change: str) -> None:
    tenant = "tenant-tamper"
    log, ids = _sqlite_chain(tmp_path, tenant)
    log._conn.execute(_SQLITE_TAMPER[change], (ids[N // 2],))
    log._conn.commit()
    assert log.verify_integrity(tenant_id=tenant)[1] > 0


def test_sqlite_cut_tail_is_detected(tmp_path) -> None:
    tenant = "tenant-tail"
    log, ids = _sqlite_chain(tmp_path, tenant)
    log._conn.execute("DELETE FROM audit_log WHERE entry_id = ?", (ids[-1],))
    log._conn.commit()
    assert log.verify_integrity(tenant_id=tenant)[1] > 0


# ── Postgres (live, migration-owned schema) ────────────────────────────────

_REQUIRES_PG = pytest.mark.skipif(
    not os.environ.get("AGENT_BOM_POSTGRES_URL"),
    reason="requires a live PostgreSQL (AGENT_BOM_POSTGRES_URL)",
)


def _pg_exec(sql: str, params: tuple) -> None:
    from agent_bom.api.postgres_common import _maintenance_connection, bypass_tenant_rls

    with bypass_tenant_rls(audit=False), _maintenance_connection() as conn:
        conn.execute(sql, params)
        conn.commit()


def _pg_ids(tenant: str) -> list[str]:
    from agent_bom.api.postgres_common import _maintenance_connection, bypass_tenant_rls

    with bypass_tenant_rls(audit=False), _maintenance_connection() as conn:
        rows = conn.execute("SELECT entry_id FROM audit_log WHERE team_id = %s ORDER BY timestamp, entry_id", (tenant,)).fetchall()
    return [row[0] for row in rows]


_PG_TAMPER = {
    "edited row": ("UPDATE audit_log SET resource = 'pkg-x' WHERE entry_id = %s", N // 2),
    "edited details": ('UPDATE audit_log SET details = details || \'{"severity": "low"}\'::jsonb WHERE entry_id = %s', N // 2),
    "deleted middle row": ("DELETE FROM audit_log WHERE entry_id = %s", N // 2),
    "cut tail": ("DELETE FROM audit_log WHERE entry_id = %s", N - 1),
}


@_REQUIRES_PG
@pytest.mark.parametrize("change", sorted(_PG_TAMPER))
def test_postgres_direct_change_is_detected(change: str) -> None:
    from agent_bom.api.postgres_common import _current_tenant, set_current_tenant
    from agent_bom.api.postgres_store import PostgresAuditLog

    store = PostgresAuditLog()
    tenant = f"tenant-tamper-{uuid.uuid4().hex[:12]}"
    token = set_current_tenant(tenant)
    try:
        for i in range(N):
            store.append(AuditEntry(action="scan", actor="w", resource=f"pkg-{i}", details={"tenant_id": tenant}))
        ids = _pg_ids(tenant)
        assert len(ids) == N
        assert store.verify_integrity(tenant_id=tenant) == (N, 0)
        sql, index = _PG_TAMPER[change]
        _pg_exec(sql, (ids[index],))
        assert store.verify_integrity(tenant_id=tenant)[1] > 0
    finally:
        _pg_exec("DELETE FROM audit_log WHERE team_id = %s", (tenant,))
        _pg_exec("DELETE FROM audit_chain_checkpoint WHERE tenant_id = %s", (tenant,))
        _current_tenant.reset(token)
