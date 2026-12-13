#!/usr/bin/env python3
"""Reject stale UI API types in Python-only preflight; CI also compares full codegen."""

from __future__ import annotations

import hashlib
from pathlib import Path


def check(root: Path) -> str | None:
    source = root / "docs/openapi/v1.json"
    target = root / "ui/lib/api-schema.generated.ts"
    try:
        expected = "// Source SHA256: " + hashlib.sha256(source.read_bytes()).hexdigest()
        first_line = target.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, IndexError):
        return "Missing API schema source/receipt; run cd ui && npm run codegen:api-schema"
    if first_line != expected:
        return "UI API types have a stale source receipt; run cd ui && npm run codegen:api-schema"
    return None


if __name__ == "__main__":
    error = check(Path(__file__).resolve().parents[1])
    if error:
        raise SystemExit(error)
    print("UI API schema source receipt is current; full codegen equality is checked in UI CI.")
