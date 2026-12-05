"""Operator entry point for stored-secret re-encryption: backend selection, run, audit record."""

from __future__ import annotations

from typing import Any

from agent_bom.api.audit_log import SQLiteAuditLog, log_action, set_audit_log
from agent_bom.api.connection_crypto import ConnectionSecretError, connections_key_configured
from agent_bom.api.durable_store import postgres_configured, sqlite_path
from agent_bom.api.stored_secrets.backends import PostgresSecretRows, SQLiteSecretRows, postgres_session
from agent_bom.api.stored_secrets.reencrypt import DEFAULT_BATCH_SIZE, MAX_BATCH_SIZE, reencrypt_secrets
from agent_bom.api.stored_secrets.targets import SECRET_KINDS
from agent_bom.core.settings import env_raw

PENDING_STATES = ("stale_key", "unbound", "legacy", "plaintext")


class ReencryptUnavailableError(RuntimeError):
    """Re-encryption cannot start: no key is configured, or the key does not resolve."""


def run_reencrypt(
    *,
    db_path: str | None,
    dry_run: bool,
    batch_size: int = DEFAULT_BATCH_SIZE,
    kinds: list[str] | None = None,
    tenant_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Run one re-encryption pass and record it; return the report with its backend name.

    Postgres when configured and no SQLite path is given (through the maintenance
    role), otherwise SQLite. Writes exactly one ``stored_secrets.reencrypt`` audit
    entry with counts. Raises :class:`ReencryptUnavailableError` before touching any row
    when no key is configured.
    """
    if not connections_key_configured():
        raise ReencryptUnavailableError("AGENT_BOM_CONNECTIONS_KEY (or its managed provider) is not configured; nothing can be decrypted.")
    options: dict[str, Any] = {"dry_run": dry_run, "batch_size": batch_size, "kinds": kinds, "tenant_ids": tenant_ids}
    try:
        if db_path is None and postgres_configured():
            with postgres_session():
                backend, report = "postgres", reencrypt_secrets(PostgresSecretRows(), **options)
        else:
            path = db_path or sqlite_path(create_parent=False)
            if not (env_raw("AGENT_BOM_AUDIT_DB") or env_raw("AGENT_BOM_DB")):
                set_audit_log(SQLiteAuditLog(path))  # record the run in the database it changed
            rows = SQLiteSecretRows(path)
            try:
                backend, report = "sqlite", reencrypt_secrets(rows, **options)
            finally:
                rows.close()
    except ConnectionSecretError as exc:
        raise ReencryptUnavailableError(str(exc)) from None
    payload = {"backend": backend, **report.to_dict()}
    _audit(payload)
    return payload


def _audit(payload: dict[str, Any]) -> None:
    """One entry per run. Field names stay inside the audit sink's tier-A allowlist and bucket cap."""
    counts = {f"total.{key}": value for key, value in payload["totals"].items()}
    for kind, report in payload["types"].items():
        per_type = {
            "pending": sum(report[state] for state in PENDING_STATES),
            "rewritten": report["rewritten"],
            "failed": report["failed"],
        }
        counts.update({f"{kind}.{key}": value for key, value in per_type.items() if value})
    log_action(
        "stored_secrets.reencrypt",
        actor="cli",
        resource="stored-secrets",
        source=payload["backend"],
        mode="dry_run" if payload["dry_run"] else "apply",
        outcome="ok" if payload["ok"] else "failed",
        count=payload["totals"]["scanned"],
        class_counts=counts,
    )


__all__ = ["DEFAULT_BATCH_SIZE", "MAX_BATCH_SIZE", "PENDING_STATES", "SECRET_KINDS", "ReencryptUnavailableError", "run_reencrypt"]
