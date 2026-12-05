"""Rewrite every stored secret to the bound v2 envelope under the primary key.

Rows are visited per secret type, per tenant, in keyset-ordered batches. Each
row is opened under its own tenant and record id (falling back to legacy Fernet
or unbound v2), and anything not already bound under the primary key is
resealed and written back with a compare-and-swap on the old value, so a
concurrent application write is never overwritten. Every batch commits on its
own: a crash loses at most one batch of work, and a rerun skips rows that are
already current, so the command is idempotent and resumable.

A row that will not open is reported by type, tenant and id, left untouched,
and makes the run fail. Plaintext and key material are never reported.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

from agent_bom.api.stored_secrets.binding import STATE_CURRENT, ConnectionSecretError, encrypt_secret, inspect_stored_secret
from agent_bom.api.stored_secrets.targets import TARGETS, RowFormatError, SecretTarget

STATE_PLAINTEXT = "plaintext"

DEFAULT_BATCH_SIZE = 500
MAX_BATCH_SIZE = 5000
_TENANT_PAGE = 200


class SecretRowBackend(Protocol):
    """Row access for one storage engine. Every read and write names its tenant."""

    def has_table(self, target: SecretTarget) -> bool:
        raise NotImplementedError

    def tenants(self, target: SecretTarget, *, after: str, limit: int) -> list[str]:
        raise NotImplementedError

    def rows(self, target: SecretTarget, tenant_id: str, *, after: str, limit: int) -> list[tuple[str, str]]:
        raise NotImplementedError

    def swap(self, target: SecretTarget, tenant_id: str, changes: list[tuple[str, str, str]]) -> int:
        """Apply ``(record_id, old_raw, new_raw)`` in one transaction; return rows changed."""
        raise NotImplementedError


@dataclass
class TypeReport:
    kind: str
    present: bool = True
    scanned: int = 0
    current: int = 0
    stale_key: int = 0
    unbound: int = 0
    legacy: int = 0
    plaintext: int = 0
    rewritten: int = 0
    conflicts: int = 0
    failed: int = 0

    def count(self, state: str) -> None:
        setattr(self, state, getattr(self, state) + 1)

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__ if name != "kind"}


@dataclass
class ReencryptReport:
    dry_run: bool
    types: dict[str, TypeReport] = field(default_factory=dict)
    failures: list[dict[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def totals(self) -> dict[str, int]:
        keys = ("scanned", "current", "stale_key", "unbound", "legacy", "plaintext", "rewritten", "conflicts", "failed")
        return {key: sum(getattr(report, key) for report in self.types.values()) for key in keys}

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "ok": self.ok,
            "totals": self.totals(),
            "types": {kind: report.to_dict() for kind, report in self.types.items()},
            "failures": list(self.failures),
        }


def _targets(kinds: Iterable[str] | None) -> list[SecretTarget]:
    if kinds is None:
        return list(TARGETS)
    wanted = set(kinds)
    unknown = wanted - {target.kind for target in TARGETS}
    if unknown:
        raise ValueError(f"unknown secret type(s): {', '.join(sorted(unknown))}")
    return [target for target in TARGETS if target.kind in wanted]


def _tenants(backend: SecretRowBackend, target: SecretTarget) -> Iterator[str]:
    after = ""
    while True:
        page = backend.tenants(target, after=after, limit=_TENANT_PAGE)
        yield from page
        if len(page) < _TENANT_PAGE:
            return
        after = page[-1]


def _classify(target: SecretTarget, tenant_id: str, record_id: str, raw: str) -> tuple[str, str] | None:
    """Return ``(plaintext, state)``, or None when the row holds no secret."""
    extracted = target.extract(raw)
    if extracted is None:
        return None
    value, is_plaintext = extracted
    if is_plaintext:
        return value, STATE_PLAINTEXT
    return inspect_stored_secret(value, tenant_id=tenant_id, record_id=record_id)


def _process_batch(
    target: SecretTarget,
    tenant_id: str,
    rows: list[tuple[str, str]],
    report: TypeReport,
    result: ReencryptReport,
) -> list[tuple[str, str, str]]:
    changes: list[tuple[str, str, str]] = []
    for record_id, raw in rows:
        try:
            opened = _classify(target, tenant_id, record_id, raw)
        except (ConnectionSecretError, RowFormatError) as exc:
            report.scanned += 1
            report.failed += 1
            reason = "undecryptable" if isinstance(exc, ConnectionSecretError) else "malformed_row"
            result.failures.append({"type": target.kind, "tenant_id": tenant_id, "record_id": record_id, "reason": reason})
            continue
        if opened is None:
            continue
        plaintext, state = opened
        report.scanned += 1
        report.count(state)
        if state == STATE_CURRENT or result.dry_run:
            continue
        token = encrypt_secret(plaintext, tenant_id=tenant_id, record_id=record_id)
        changes.append((record_id, raw, target.replace(raw, token)))
    return changes


def reencrypt_secrets(
    backend: SecretRowBackend,
    *,
    dry_run: bool = False,
    batch_size: int = DEFAULT_BATCH_SIZE,
    kinds: Iterable[str] | None = None,
    tenant_ids: Iterable[str] | None = None,
) -> ReencryptReport:
    """Rebind every stored secret to its tenant and record under the primary key.

    ``dry_run`` only counts rows per type and form; ``tenant_ids`` limits the run
    to those tenants. Raises ``ValueError`` for an out-of-range batch size or an
    unknown secret type.
    """
    if not 1 <= batch_size <= MAX_BATCH_SIZE:
        raise ValueError(f"batch size must be between 1 and {MAX_BATCH_SIZE}")
    result = ReencryptReport(dry_run=dry_run)
    only_tenants = sorted({tenant for tenant in tenant_ids or () if tenant}) or None
    for target in _targets(kinds):
        report = result.types.setdefault(target.kind, TypeReport(target.kind))
        if not backend.has_table(target):
            report.present = False
            continue
        for tenant_id in only_tenants or _tenants(backend, target):
            after = ""
            while True:
                rows = backend.rows(target, tenant_id, after=after, limit=batch_size)
                if not rows:
                    break
                changes = _process_batch(target, tenant_id, rows, report, result)
                if changes:
                    changed = backend.swap(target, tenant_id, changes)
                    report.rewritten += changed
                    report.conflicts += len(changes) - changed
                after = rows[-1][0]
                if len(rows) < batch_size:
                    break
    return result


__all__ = [
    "DEFAULT_BATCH_SIZE",
    "MAX_BATCH_SIZE",
    "STATE_PLAINTEXT",
    "ReencryptReport",
    "SecretRowBackend",
    "TypeReport",
    "reencrypt_secrets",
]
