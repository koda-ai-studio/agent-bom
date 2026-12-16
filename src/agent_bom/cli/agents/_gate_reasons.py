"""How the scan exit line names the finding that tripped a gate."""

from __future__ import annotations

from typing import Any

from agent_bom.evidence.malicious_basis import malicious_label
from agent_bom.security import sanitize_text


def malicious_finding_reason(finding: Any) -> str:
    asset_kind = "package" if finding.asset.asset_type == "package" else finding.asset.asset_type.replace("_", " ")
    reason = finding.malicious_reason or f"known malicious {asset_kind}"
    return f"{malicious_label(finding.malicious_reason)} {asset_kind} {finding.asset.name} ({reason})"


def malicious_package_reason(pkg: Any) -> str:
    reason = getattr(pkg, "malicious_reason", None) or "known malicious package"
    return f"{malicious_label(getattr(pkg, 'malicious_reason', None))} package {pkg.name} ({reason})"


def finding_kind(finding: Any) -> str:
    """The detector's own category (``plaintext secret``) over a broad type bucket like PROMPT_SECURITY."""
    evidence = getattr(finding, "evidence", None)
    category = evidence.get("category") if isinstance(evidence, dict) else None
    if isinstance(category, str) and category.strip():
        return sanitize_text(category.strip().replace("_", " "), max_len=80)
    return str(finding.finding_type.value)
