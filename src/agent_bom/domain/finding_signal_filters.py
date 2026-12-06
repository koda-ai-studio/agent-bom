"""Per-row signal filters on the findings queue: known exploitation, fix availability and cryptography.

Shared by the in-memory scan rows and the hub store's scoped walk through
:func:`agent_bom.finding_scope.row_matches_scope`, so the two cannot diverge.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_bom.cbom.families import algorithm_family


def row_has_fix(row: Mapping[str, Any]) -> bool:
    """Whether a finding records a version that fixes it: ``fixed_version`` or any ``remediation_versions`` entry."""
    versions = row.get("remediation_versions")
    has_remediation_version = isinstance(versions, (list, tuple)) and any(str(value).strip() for value in versions)
    return bool(str(row.get("fixed_version") or "").strip()) or has_remediation_version


def row_matches_signal_filters(row: Mapping[str, Any], filters: Mapping[str, str]) -> bool:
    """``kev``, ``fix`` and crypto filters; an absent filter matches every row."""
    # KEV leads the executive headline, "actively exploited, fix these first", so the list must answer it.
    # An absent verdict is not a match: a row nobody checked is never presented as known-exploited.
    wanted_kev = filters.get("kev")
    if wanted_kev is not None and (row.get("is_kev") is True) is not (str(wanted_kev).strip().lower() in {"true", "1", "yes"}):
        return False
    # Fix availability splits the queue into "upgrade" and "mitigate".
    wanted_fix = filters.get("fix")
    if wanted_fix in ("available", "none") and row_has_fix(row) is not (wanted_fix == "available"):
        return False
    return row_matches_crypto_filters(row, filters)


def row_matches_crypto_filters(row: Mapping[str, Any], filters: Mapping[str, str]) -> bool:
    """``crypto_class`` (quantum-readiness class) and ``crypto_family`` (algorithm family) filters.

    Only quantum-readiness findings carry the evidence they read, so any other
    finding never matches an active crypto filter.
    """
    wanted_class, wanted_family = filters.get("crypto_class"), filters.get("crypto_family")
    if wanted_class is None and wanted_family is None:
        return True
    evidence = row.get("evidence")
    evidence = evidence if isinstance(evidence, Mapping) else {}
    if str(row.get("finding_type") or "").strip().upper() != "QUANTUM_READINESS":
        return False
    if wanted_class is not None and str(evidence.get("quantum_readiness") or "") != wanted_class:
        return False
    return wanted_family is None or algorithm_family(evidence.get("algorithm")) == wanted_family
