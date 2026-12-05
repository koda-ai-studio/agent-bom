"""File loading for ``agent-bom attest compliance-verify``: bundles and trusted key files."""

from __future__ import annotations

import json
from pathlib import Path

_MAX_BUNDLE_BYTES = 256 * 1024 * 1024
_MAX_PUBLIC_KEY_BYTES = 64 * 1024


def load_compliance_bundle(path: Path) -> dict:
    """Load a compliance bundle from its ``json`` or ``jsonl`` rendering.

    The jsonl rendering streams ``{"meta": ...}`` then one ``{"control": ...}``
    / ``{"audit": ...}`` per line. Both renderings cover the SAME canonical
    body, so reassembling meta + controls + audit_events reproduces exactly
    what the signature was computed over.
    """
    if path.stat().st_size > _MAX_BUNDLE_BYTES:
        raise ValueError("bundle_too_large")
    text = path.read_text(encoding="utf-8")
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        loaded = None
    if isinstance(loaded, dict):
        return loaded
    if loaded is not None:
        raise ValueError("bundle_unreadable")

    body: dict = {}
    controls: list = []
    audit_events: list = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise ValueError("bundle_unreadable") from None
        if not isinstance(record, dict):
            raise ValueError("bundle_unreadable")
        if "meta" in record and isinstance(record["meta"], dict):
            body = dict(record["meta"])
        elif "control" in record:
            controls.append(record["control"])
        elif "audit" in record:
            audit_events.append(record["audit"])
    if not body:
        raise ValueError("bundle_unreadable")
    body["controls"] = controls
    body["audit_events"] = audit_events
    return body


def compliance_trusted_pems(
    public_key_paths: tuple[str, ...], body: dict, *, trust_embedded_key: bool, checks: list[str]
) -> tuple[list[str], str]:
    """Return ``(pems, failure_reason)``: operator key files, else the self-attesting embedded keys when allowed."""
    pems: list[str] = []
    for raw_path in public_key_paths:
        key_path = Path(raw_path)
        if key_path.stat().st_size > _MAX_PUBLIC_KEY_BYTES:
            return [], "trusted_public_key_file_too_large"
        try:
            pems.append(key_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError):
            return [], "trusted_public_key_unreadable"
    if not pems and trust_embedded_key:
        embedded = body.get("signature_public_key_pem")
        if not isinstance(embedded, str) or not embedded:
            return [], "no_trusted_public_key"
        checks.append("trust:embedded_key_self_attesting")
        embedded_pq = body.get("signature_pq_public_key_pem")
        pems = [embedded] + ([embedded_pq] if isinstance(embedded_pq, str) and embedded_pq else [])
    if not pems:
        checks.append("trust:embedded_key_rejected")
        return [], "no_trusted_public_key"
    return pems, ""
