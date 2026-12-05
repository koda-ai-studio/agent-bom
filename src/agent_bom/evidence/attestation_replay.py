"""Replay guards for signed attestations: consume each evidence identity once until it expires."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Protocol

from agent_bom.evidence.hybrid_signing import AttestationTrustError


class AttestationReplayStore(Protocol):
    """Consume a signed evidence identity once until its expiry."""

    def consume(
        self,
        *,
        tenant_id: str,
        evidence_id: str,
        nonce: str,
        expires_at: datetime,
        now: datetime,
    ) -> str:
        pass


class MemoryAttestationReplayStore:
    """Bounded process-local replay guard for library callers and tests."""

    def __init__(self, *, max_entries: int = 10_000) -> None:
        if max_entries < 1 or max_entries > 1_000_000:
            raise AttestationTrustError("replay_store_size_invalid")
        self._max_entries = max_entries
        self._entries: dict[tuple[str, str, str], float] = {}
        self._lock = threading.Lock()

    def consume(
        self,
        *,
        tenant_id: str,
        evidence_id: str,
        nonce: str,
        expires_at: datetime,
        now: datetime,
    ) -> str:
        key = (tenant_id, evidence_id, nonce)
        now_epoch = now.timestamp()
        with self._lock:
            self._entries = {entry: expiry for entry, expiry in self._entries.items() if expiry > now_epoch}
            if key in self._entries:
                return "replay"
            if len(self._entries) >= self._max_entries:
                return "full"
            self._entries[key] = expires_at.timestamp()
        return "accepted"


class SQLiteAttestationReplayStore:
    """SQLite-backed replay guard shared safely across CLI processes."""

    def __init__(self, path: str | Path, *, max_entries: int = 100_000) -> None:
        if max_entries < 1 or max_entries > 1_000_000:
            raise AttestationTrustError("replay_store_size_invalid")
        self._path = Path(path)
        self._max_entries = max_entries

    def consume(
        self,
        *,
        tenant_id: str,
        evidence_id: str,
        nonce: str,
        expires_at: datetime,
        now: datetime,
    ) -> str:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self._path, timeout=5) as connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS attestation_replay ("
                    "tenant_id TEXT NOT NULL, evidence_id TEXT NOT NULL, nonce TEXT NOT NULL, "
                    "expires_at REAL NOT NULL, PRIMARY KEY (tenant_id, evidence_id, nonce))"
                )
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM attestation_replay WHERE expires_at <= ?", (now.timestamp(),))
                existing = connection.execute(
                    "SELECT 1 FROM attestation_replay WHERE tenant_id = ? AND evidence_id = ? AND nonce = ?",
                    (tenant_id, evidence_id, nonce),
                ).fetchone()
                if existing is not None:
                    connection.rollback()
                    return "replay"
                count = int(connection.execute("SELECT COUNT(*) FROM attestation_replay").fetchone()[0])
                if count >= self._max_entries:
                    connection.rollback()
                    return "full"
                connection.execute(
                    "INSERT INTO attestation_replay (tenant_id, evidence_id, nonce, expires_at) VALUES (?, ?, ?, ?)",
                    (tenant_id, evidence_id, nonce, expires_at.timestamp()),
                )
                connection.commit()
            return "accepted"
        except sqlite3.Error:
            return "unavailable"
