"""Select one MCP server instance and its findings from a scan report for attestation."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from agent_bom.evidence.hybrid_signing import AttestationSigningError


def iter_mcp_servers(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    agents = report.get("agents") or []
    if not isinstance(agents, list):
        return servers
    for agent in agents:
        if not isinstance(agent, dict):
            continue
        nested = agent.get("mcp_servers") or []
        if not isinstance(nested, list):
            continue
        for server in nested:
            if isinstance(server, dict):
                servers.append(server)
    return servers


def match_mcp_server(report: Mapping[str, Any], server: str) -> dict[str, Any]:
    needle = server.strip()
    if not needle:
        raise AttestationSigningError("mcp_server_required")
    matches: list[dict[str, Any]] = []
    for candidate in iter_mcp_servers(report):
        names = {
            str(candidate.get("name") or ""),
            str(candidate.get("stable_id") or ""),
            str(candidate.get("canonical_id") or ""),
            str(candidate.get("registry_id") or ""),
        }
        if needle in names:
            matches.append(candidate)
    if not matches:
        raise AttestationSigningError("mcp_server_not_found")
    if len(matches) > 1:
        raise AttestationSigningError("mcp_server_ambiguous")
    return matches[0]


def normalize_finding_for_digest(finding: Mapping[str, Any]) -> dict[str, str] | None:
    finding_id = finding.get("finding_id") or finding.get("id")
    if not isinstance(finding_id, str) or not finding_id:
        return None
    rule_id = finding.get("rule_id") or finding.get("vulnerability_id") or finding.get("cve_id") or ""
    category = finding.get("category") or finding.get("finding_category") or finding.get("finding_type") or ""
    return {
        "finding_id": str(finding_id),
        "rule_id": str(rule_id),
        "severity": str(finding.get("severity") or ""),
        "category": str(category),
    }


def findings_for_server(report: Mapping[str, Any], server: Mapping[str, Any]) -> list[dict[str, str]]:
    server_name = str(server.get("name") or "")
    server_ids = {
        server_name,
        str(server.get("stable_id") or ""),
        str(server.get("canonical_id") or ""),
    }
    server_ids.discard("")
    packages_raw = server.get("packages")
    packages: list[Any] = packages_raw if isinstance(packages_raw, list) else []
    package_names = {str(pkg.get("name") or "").lower() for pkg in packages if isinstance(pkg, dict) and pkg.get("name")}
    related: list[dict[str, str]] = []
    seen: set[str] = set()
    findings_raw_value = report.get("findings")
    findings_raw: list[Any] = findings_raw_value if isinstance(findings_raw_value, list) else []
    for finding in findings_raw:
        if not isinstance(finding, Mapping):
            continue
        normalized = normalize_finding_for_digest(finding)
        if normalized is None or normalized["finding_id"] in seen:
            continue
        matched = False
        affected = finding.get("affected_servers") or []
        if isinstance(affected, list) and server_name and server_name in affected:
            matched = True
        asset = finding.get("asset")
        if isinstance(asset, Mapping):
            asset_keys = {
                str(asset.get("name") or ""),
                str(asset.get("stable_id") or ""),
                str(asset.get("canonical_id") or ""),
            }
            if server_ids & asset_keys:
                matched = True
        title = str(finding.get("title") or "").lower()
        for pkg_name in package_names:
            if pkg_name and pkg_name in title:
                matched = True
                break
        if matched:
            seen.add(normalized["finding_id"])
            related.append(normalized)
    if not related:
        # Bind the whole finding set when linkage fields are absent so the digest
        # still covers scan evidence for the selected instance.
        for finding in findings_raw:
            if not isinstance(finding, Mapping):
                continue
            normalized = normalize_finding_for_digest(finding)
            if normalized is None or normalized["finding_id"] in seen:
                continue
            seen.add(normalized["finding_id"])
            related.append(normalized)
    return related


def default_verdict(server: Mapping[str, Any], findings: Sequence[Mapping[str, Any]]) -> str:
    if server.get("security_blocked") is True:
        return "BLOCK"
    severities = {str(f.get("severity") or "").lower() for f in findings}
    if "critical" in severities:
        return "FAIL"
    if "high" in severities or findings:
        return "WARN"
    return "PASS"
