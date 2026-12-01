"""Fail closed on OSV execution/report errors; allow only unfixed advisories.

Consumes OSV-Scanner v2 JSON, never its human-readable table. Exit status 1
means findings; other nonzero statuses are scanner failures, not exemptions.

    check_osv_report.py REPORT STATUS [--baseline BASE_REPORT BASE_STATUS]

With ``--baseline``, fixable findings the base branch already has are warnings,
not failures; every other rule, including fail-closed on either report, holds.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

FindingKey = tuple[str, str, str, str]


def fixable_findings(report: object, status: int) -> set[FindingKey] | None:
    """Return the fixable findings of a complete report, or None when the report cannot be trusted."""
    if status not in (0, 1) or not isinstance(report, dict):
        return None
    results = report.get("results")
    if not isinstance(results, list):
        return None
    findings = 0
    fixable: set[FindingKey] = set()
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            return None
        for package in result["packages"]:
            if not isinstance(package, dict):
                return None
            vulnerabilities = package.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                return None
            for vulnerability in vulnerabilities:
                findings += 1
                if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
                    return None
                affected = vulnerability.get("affected")
                if not isinstance(affected, list) or not affected:
                    return None
                for item in affected:
                    if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
                        return None
                    ranges = item.get("ranges", [])
                    if not isinstance(ranges, list):
                        return None
                    for version_range in ranges:
                        if not isinstance(version_range, dict) or not isinstance(version_range.get("events"), list):
                            return None
                        for event in version_range["events"]:
                            if not isinstance(event, dict):
                                return None
                            if "fixed" in event:
                                fixable.add(_finding_key(package, vulnerability))
    # A findings exit without findings is not evidence for an exemption.
    if not ((status == 0 and findings == 0) or (status == 1 and findings > 0)):
        return None
    return fixable


def _finding_key(package: dict, vulnerability: dict) -> FindingKey:
    identity = package.get("package")
    identity = identity if isinstance(identity, dict) else {}
    return (str(identity.get("ecosystem")), str(identity.get("name")), str(identity.get("version")), str(vulnerability["id"]))


def evaluate(report: object, status: int, baseline: set[FindingKey] | None = None) -> bool:
    """Return whether a complete, structurally valid report passes the gate.

    With a baseline (the base branch's fixable findings), only fixable findings the change
    introduces fail: an advisory published against a dependency already on the base branch
    is fixed by its own change instead of failing every unrelated one.
    """
    fixable = fixable_findings(report, status)
    return fixable is not None and not (fixable - (baseline or set()))


def _objects(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def print_failure_details(report: object, status: int, only: set[FindingKey] | None = None, prefix: str = "OSV finding: ") -> None:
    """Show actionable fields without dumping paths or untrusted terminal text."""
    if only is None:
        print(f"OSV scanner exit status: {status}")
    if not isinstance(report, dict):
        return
    for result in _objects(report.get("results")):
        for package in _objects(result.get("packages")):
            identity = package.get("package")
            identity = identity if isinstance(identity, dict) else {}
            for vulnerability in _objects(package.get("vulnerabilities")):
                if only is not None and (not vulnerability.get("id") or _finding_key(package, vulnerability) not in only):
                    continue
                fixes = sorted(
                    {
                        event["fixed"]
                        for affected in _objects(vulnerability.get("affected"))
                        for version_range in _objects(affected.get("ranges"))
                        for event in _objects(version_range.get("events"))
                        if isinstance(event.get("fixed"), str)
                    }
                )
                details = {key: identity.get(key) for key in ("version", "ecosystem")}
                details.update(package=identity.get("name"), advisory=vulnerability.get("id"), fixed=fixes)
                # JSON escapes line breaks and terminal controls in advisory data.
                print(prefix + json.dumps(details, ensure_ascii=True, sort_keys=True))


def _load(path: str, status: str) -> tuple[object, int]:
    return json.loads(Path(path).read_text()), int(status)


def main() -> int:
    args = sys.argv[1:]
    try:
        if len(args) not in (2, 5) or (len(args) == 5 and args[2] != "--baseline"):
            raise ValueError("usage: check_osv_report.py REPORT STATUS [--baseline BASE_REPORT BASE_STATUS]")
        report, status = _load(args[0], args[1])
        base = _load(args[3], args[4]) if len(args) == 5 else None
    except (OSError, ValueError):
        print("::error::OSV report is missing or invalid")
        return 1
    baseline = None
    if base is not None:
        baseline = fixable_findings(*base)
        if baseline is None:
            print_failure_details(*base)
            print("::error::OSV scan of the base branch failed or its report is incomplete")
            return 1
    fixable = fixable_findings(report, status)
    if fixable is None or fixable - (baseline or set()):
        print_failure_details(report, status, None if fixable is None or baseline is None else fixable - baseline)
        print("::error::OSV scan failed, report is incomplete, or a finding has an available fix")
        return 1
    existing = fixable & (baseline or set())
    if existing:
        print_failure_details(report, status, existing, prefix="::warning::Fixable advisory already on the base branch: ")
    passed = "no fixable finding the change introduces" if baseline is not None else "no findings or only advisories without recorded fixes"
    print(f"OSV gate passed: {passed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
