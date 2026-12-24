"""Provider-confirmed findings from scoped cloud audit aggregates."""

from __future__ import annotations

from typing import Any


def derive_behavioral_findings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Require confirmed provider success for access. Failures can have causes other than a denial."""
    findings: list[dict[str, Any]] = []
    for rec in records:
        identity: dict[str, Any] = {
            key: rec[key] for key in ("principal", "resource", "action", "principal_arn", "principal_type", "region") if key in rec
        }
        successes = rec.get("success_count", 0)
        failures = rec.get("failure_count", 0)
        if rec.get("is_sensitive_resource") and successes > 0:
            findings.append(
                {
                    **identity,
                    "kind": "sensitive_resource_access",
                    "severity": "medium",
                    "observed_count": successes,
                    "last_seen": rec.get("last_success", ""),
                    "message": f"{rec['principal']} {rec['action']} sensitive resource {rec['resource']} ({successes}x)",
                }
            )
        if failures >= 3:
            findings.append(
                {
                    **identity,
                    "kind": "repeated_access_failure",
                    "severity": "low",
                    "failure_count": failures,
                    "last_seen": rec.get("last_failure", ""),
                    "message": f"{rec['principal']} had {failures} failed {rec['action']} attempts on {rec['resource']}",
                }
            )
    findings.sort(key=lambda f: (f["kind"], f["principal"], f["resource"], f["action"]))
    return findings
