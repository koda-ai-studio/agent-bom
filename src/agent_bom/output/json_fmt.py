"""JSON report output format."""

from __future__ import annotations

from typing import Any, TextIO

from agent_bom.advisory_ids import severity_provenance_fields, vulnerability_enrichment_metadata
from agent_bom.asset_provenance import package_discovery_provenance, package_version_provenance
from agent_bom.canonical_ids import CANONICAL_ID_SCHEMA_VERSION
from agent_bom.compliance_utils import effective_blast_radius_tags, framework_qualified_blast_radius_tags
from agent_bom.evidence.iac_identity import prepare_iac_occurrences
from agent_bom.evidence.malicious_basis import package_basis_fields
from agent_bom.evidence.report_comparison import scan_target_scope_id
from agent_bom.exploitability import fused_triage_priority
from agent_bom.finding import Finding, _forward_fixed_version
from agent_bom.models import AIBOMReport, BlastRadius
from agent_bom.output.exposure_path import exposure_path_for_report_finding
from agent_bom.output.finding_views import blast_radius_output_tags, cve_findings
from agent_bom.output.json_inventory import _DISCOVERY_PROVENANCE_SCHEMA_FIELDS as _DISCOVERY_PROVENANCE_SCHEMA_FIELDS
from agent_bom.output.json_inventory import _INVENTORY_SCHEMA_AGENT_TYPES as _INVENTORY_SCHEMA_AGENT_TYPES
from agent_bom.output.json_inventory import _INVENTORY_SCHEMA_ECOSYSTEMS as _INVENTORY_SCHEMA_ECOSYSTEMS
from agent_bom.output.json_inventory import _INVENTORY_SCHEMA_TRANSPORTS as _INVENTORY_SCHEMA_TRANSPORTS
from agent_bom.output.json_inventory import _SECURITY_INTELLIGENCE_SCHEMA_FIELDS as _SECURITY_INTELLIGENCE_SCHEMA_FIELDS
from agent_bom.output.json_inventory import _VERSION_PROVENANCE_SCHEMA_FIELDS as _VERSION_PROVENANCE_SCHEMA_FIELDS
from agent_bom.output.json_inventory import INVENTORY_SNAPSHOT_SCHEMA_VERSION as INVENTORY_SNAPSHOT_SCHEMA_VERSION
from agent_bom.output.json_inventory import _build_ai_bom_entities_snapshot as _build_ai_bom_entities_snapshot
from agent_bom.output.json_inventory import _build_inventory_snapshot as _build_inventory_snapshot
from agent_bom.output.json_inventory import _drop_empty as _drop_empty
from agent_bom.output.json_inventory import _schema_agent_type as _schema_agent_type
from agent_bom.output.json_inventory import _schema_discovery_provenance as _schema_discovery_provenance
from agent_bom.output.json_inventory import _schema_ecosystem as _schema_ecosystem
from agent_bom.output.json_inventory import _schema_package as _schema_package
from agent_bom.output.json_inventory import _schema_security_intelligence as _schema_security_intelligence
from agent_bom.output.json_inventory import _schema_server as _schema_server
from agent_bom.output.json_inventory import _schema_tool as _schema_tool
from agent_bom.output.json_inventory import _schema_transport as _schema_transport
from agent_bom.output.json_inventory import _schema_version_provenance as _schema_version_provenance
from agent_bom.output.json_inventory import _snapshot_payload as _snapshot_payload
from agent_bom.output.json_sections import _package_occurrence_to_dict, _severity_label, _severity_state, agents_json
from agent_bom.output.json_writer import write_json_document, write_json_file
from agent_bom.output.possibly_affected import json_section as possibly_affected_json
from agent_bom.output.report_packing import pack_report
from agent_bom.output.side_findings import _append_side_findings, stamp_finding_node_ids
from agent_bom.output.vulnerability_counts import report_summary
from agent_bom.redaction.payload import StreamingRedaction
from agent_bom.redaction.report_paths import prepare_iac_path_redaction
from agent_bom.security import sanitize_sensitive_payload
from agent_bom.vex import is_vex_suppressed

SCAN_REPORT_SCHEMA_VERSION = "1.0"
__all__ = ["INVENTORY_SNAPSHOT_SCHEMA_VERSION", "_DISCOVERY_PROVENANCE_SCHEMA_FIELDS", "_INVENTORY_SCHEMA_AGENT_TYPES",
    "_INVENTORY_SCHEMA_ECOSYSTEMS", "_INVENTORY_SCHEMA_TRANSPORTS", "_SECURITY_INTELLIGENCE_SCHEMA_FIELDS",
    "_VERSION_PROVENANCE_SCHEMA_FIELDS", "_build_ai_bom_entities_snapshot", "_build_inventory_snapshot", "_drop_empty",
    "_schema_agent_type", "_schema_discovery_provenance", "_schema_ecosystem", "_schema_package",
    "_schema_security_intelligence", "_schema_server", "_schema_tool", "_schema_transport", "_schema_version_provenance",
    "_snapshot_payload"]  # fmt: skip
SCAN_RUN_SCHEMA_VERSION = "1"
BLAST_RADIUS_SCHEMA_VERSION = "2"
_FINDING_SEVERITIES = ("critical", "high", "medium", "low", "unknown")


def _risk_narrative(item: dict) -> str:
    """Build plain-text risk narrative for a remediation item."""
    vuln_id = item["vulns"][0] if item["vulns"] else "this vulnerability"
    agents = ", ".join(item["agents"][:3]) or "affected agents"
    creds = ", ".join(item["creds"][:3])
    tools = ", ".join(item["tools"][:3])

    parts = [f"If not remediated, an attacker exploiting {vuln_id}"]
    if creds:
        parts.append(f"can exfiltrate {creds}")
    parts.append(f"via {agents}")
    if tools:
        parts.append(f"through {tools}")
    return " ".join(parts) + "."


def _build_finding_summary(findings: list[dict[str, object]]) -> dict[str, Any]:
    """Summarize the unified finding stream, independent of package CVE counts."""
    by_severity = dict.fromkeys(_FINDING_SEVERITIES, 0)
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    suppressed = 0
    for finding in findings:
        if finding.get("suppressed") is True:
            # Suppressed rows stay in the stream with their reason; active counts exclude them.
            suppressed += 1
            continue
        severity = str(finding.get("effective_severity") or finding.get("severity") or "unknown").lower()
        if severity not in by_severity:
            severity = "unknown"
        by_severity[severity] += 1
        finding_type = str(finding.get("finding_type") or "UNKNOWN")
        source = str(finding.get("source") or "UNKNOWN")
        by_type[finding_type] = by_type.get(finding_type, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1
    return {
        "total": len(findings) - suppressed,
        "suppressed": suppressed,
        "by_severity": by_severity,
        "by_type": dict(sorted(by_type.items())),
        "by_source": dict(sorted(by_source.items())),
    }


def _build_remediation_json(report: AIBOMReport) -> list[dict]:
    """Build JSON-serializable remediation plan with named assets and percentages."""
    # Reuse canonical findings; rebuilding BlastRadius projections is expensive.
    cve_rows = cve_findings(report)
    return remediation_json(cve_rows, total_agents=report.total_agents)


def remediation_json(cve_rows: list[Finding], *, total_agents: int = 0) -> list[dict]:
    """Serialize upgrade actions consistently for reports and current findings."""
    from agent_bom.output import build_remediation_plan

    plan = build_remediation_plan(cve_rows)
    total_agents = total_agents or len({agent for row in cve_rows for agent in row.affected_agents}) or 1

    total_creds = len({name for finding in cve_rows for name in finding.exposed_credentials}) or 1
    total_tools = len({name for finding in cve_rows for name in finding.exposed_tools}) or 1

    result = []
    for item in plan:
        n_agents = len(item["agents"])
        n_creds = len(item["creds"])
        n_tools = len(item["tools"])
        result.append(
            {
                "package": item["package"],
                "ecosystem": item["ecosystem"],
                "current_version": item["current"],
                "fixed_version": item["fix"],
                "severity": item["max_severity"].value,
                "is_kev": item["has_kev"],
                "impact_score": item["impact"],
                "priority": item["priority"],
                "ranking_score": item.get("ranking_score", item["impact"]),
                "ranking_reasons": item.get("ranking_reasons", []),
                "ranking_rationale": item.get("ranking_rationale", ""),
                "action": item["action"],
                "reason": item.get("reason"),
                "command": item.get("command"),
                "verify_command": item.get("verify_command"),
                "vulnerabilities": item["vulns"],
                "affected_agents": item["agents"],
                "agents_pct": round(n_agents / total_agents * 100),
                "exposed_credentials": item["creds"],
                "credentials_pct": round(n_creds / total_creds * 100) if n_creds else 0,
                "server_credentials": item.get("server_creds"),
                "server_credential_count": None if item.get("server_creds") is None else len(item["server_creds"]),
                "reachable_tools": item["tools"],
                "tools_pct": round(n_tools / total_tools * 100) if n_tools else 0,
                "owasp_tags": item["owasp"],
                "atlas_tags": item["atlas"],
                "nist_ai_rmf_tags": item["nist"],
                "owasp_mcp_tags": item["owasp_mcp"],
                "owasp_agentic_tags": item["owasp_agentic"],
                "eu_ai_act_tags": item["eu_ai_act"],
                "nist_csf_tags": item["nist_csf"],
                "iso_27001_tags": item["iso_27001"],
                "soc2_tags": item["soc2"],
                "cis_tags": item["cis"],
                "references": item.get("references", []),
                "risk_narrative": _risk_narrative(item),
            }
        )
    return result


def _build_framework_summary(blast_radii: list[BlastRadius]) -> dict:
    """Aggregate OWASP + ATLAS tag coverage across all blast radius findings."""
    from collections import Counter

    from agent_bom.atlas import ATLAS_TECHNIQUES
    from agent_bom.cis_controls import CIS_CONTROLS
    from agent_bom.eu_ai_act import EU_AI_ACT
    from agent_bom.iso_27001 import ISO_27001
    from agent_bom.nist_ai_rmf import NIST_AI_RMF
    from agent_bom.nist_csf import NIST_CSF
    from agent_bom.owasp import OWASP_LLM_TOP10
    from agent_bom.owasp_agentic import OWASP_AGENTIC_TOP10
    from agent_bom.owasp_mcp import OWASP_MCP_TOP10
    from agent_bom.soc2 import SOC2_TSC

    owasp_counts: Counter[str] = Counter()
    atlas_counts: Counter[str] = Counter()
    nist_counts: Counter[str] = Counter()
    owasp_mcp_counts: Counter[str] = Counter()
    owasp_agentic_counts: Counter[str] = Counter()
    eu_ai_act_counts: Counter[str] = Counter()
    nist_csf_counts: Counter[str] = Counter()
    iso_27001_counts: Counter[str] = Counter()
    soc2_counts: Counter[str] = Counter()
    cis_counts: Counter[str] = Counter()
    for br in blast_radii:
        tags = effective_blast_radius_tags(br)
        for tag in tags["owasp_tags"]:
            owasp_counts[tag] += 1
        for tag in tags["atlas_tags"]:
            atlas_counts[tag] += 1
        for tag in tags["nist_ai_rmf_tags"]:
            nist_counts[tag] += 1
        for tag in tags["owasp_mcp_tags"]:
            owasp_mcp_counts[tag] += 1
        for tag in tags["owasp_agentic_tags"]:
            owasp_agentic_counts[tag] += 1
        for tag in tags["eu_ai_act_tags"]:
            eu_ai_act_counts[tag] += 1
        for tag in tags["nist_csf_tags"]:
            nist_csf_counts[tag] += 1
        for tag in tags["iso_27001_tags"]:
            iso_27001_counts[tag] += 1
        for tag in tags["soc2_tags"]:
            soc2_counts[tag] += 1
        for tag in tags["cis_tags"]:
            cis_counts[tag] += 1

    return {
        "owasp_llm_top10": [
            {
                "code": code,
                "name": OWASP_LLM_TOP10[code],
                "findings": owasp_counts.get(code, 0),
                "triggered": code in owasp_counts,
            }
            for code in sorted(OWASP_LLM_TOP10.keys())
        ],
        "mitre_atlas": [
            {
                "technique_id": tid,
                "name": ATLAS_TECHNIQUES[tid],
                "findings": atlas_counts.get(tid, 0),
                "triggered": tid in atlas_counts,
            }
            for tid in sorted(ATLAS_TECHNIQUES.keys())
        ],
        "nist_ai_rmf": [
            {
                "subcategory_id": sid,
                "name": NIST_AI_RMF[sid],
                "findings": nist_counts.get(sid, 0),
                "triggered": sid in nist_counts,
            }
            for sid in sorted(NIST_AI_RMF.keys())
        ],
        "owasp_mcp_top10": [
            {
                "code": code,
                "name": OWASP_MCP_TOP10[code],
                "findings": owasp_mcp_counts.get(code, 0),
                "triggered": code in owasp_mcp_counts,
            }
            for code in sorted(OWASP_MCP_TOP10.keys())
        ],
        "owasp_agentic_top10": [
            {
                "code": code,
                "name": OWASP_AGENTIC_TOP10[code],
                "findings": owasp_agentic_counts.get(code, 0),
                "triggered": code in owasp_agentic_counts,
            }
            for code in sorted(OWASP_AGENTIC_TOP10.keys())
        ],
        "eu_ai_act": [
            {
                "code": code,
                "name": EU_AI_ACT[code],
                "findings": eu_ai_act_counts.get(code, 0),
                "triggered": code in eu_ai_act_counts,
            }
            for code in sorted(EU_AI_ACT.keys())
        ],
        "nist_csf": [
            {
                "code": code,
                "name": NIST_CSF[code],
                "findings": nist_csf_counts.get(code, 0),
                "triggered": code in nist_csf_counts,
            }
            for code in sorted(NIST_CSF.keys())
        ],
        "iso_27001": [
            {
                "code": code,
                "name": ISO_27001[code],
                "findings": iso_27001_counts.get(code, 0),
                "triggered": code in iso_27001_counts,
            }
            for code in sorted(ISO_27001.keys())
        ],
        "soc2_tsc": [
            {
                "code": code,
                "name": SOC2_TSC[code],
                "findings": soc2_counts.get(code, 0),
                "triggered": code in soc2_counts,
            }
            for code in sorted(SOC2_TSC.keys())
        ],
        "cis_controls": [
            {
                "code": code,
                "name": CIS_CONTROLS[code],
                "findings": cis_counts.get(code, 0),
                "triggered": code in cis_counts,
            }
            for code in sorted(CIS_CONTROLS.keys())
        ],
        "total_owasp_triggered": sum(1 for c in owasp_counts if owasp_counts[c] > 0),
        "total_atlas_triggered": sum(1 for c in atlas_counts if atlas_counts[c] > 0),
        "total_nist_triggered": sum(1 for c in nist_counts if nist_counts[c] > 0),
        "total_owasp_mcp_triggered": sum(1 for c in owasp_mcp_counts if owasp_mcp_counts[c] > 0),
        "total_owasp_agentic_triggered": sum(1 for c in owasp_agentic_counts if owasp_agentic_counts[c] > 0),
        "total_eu_ai_act_triggered": sum(1 for c in eu_ai_act_counts if eu_ai_act_counts[c] > 0),
        "total_nist_csf_triggered": sum(1 for c in nist_csf_counts if nist_csf_counts[c] > 0),
        "total_iso_27001_triggered": sum(1 for c in iso_27001_counts if iso_27001_counts[c] > 0),
        "total_soc2_triggered": sum(1 for c in soc2_counts if soc2_counts[c] > 0),
        "total_cis_triggered": sum(1 for c in cis_counts if cis_counts[c] > 0),
    }


def _build_asset_inventory(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    """Materialize unique finding assets for cross-surface joins.

    Findings may repeat the same package, cloud resource, or MCP server. Keep
    one stable asset record and attach the finding IDs that reference it so the
    UI/control plane can navigate from inventory to evidence without treating
    repeated finding rows as duplicate assets.
    """
    assets: dict[str, dict[str, object]] = {}
    for finding in findings:
        raw_asset = finding.get("asset")
        if not isinstance(raw_asset, dict):
            continue
        stable_id = str(raw_asset.get("stable_id") or raw_asset.get("canonical_id") or "").strip()
        if not stable_id:
            continue
        asset = assets.setdefault(
            stable_id,
            {
                "schema_version": "1",
                "stable_id": stable_id,
                "canonical_id": str(raw_asset.get("canonical_id") or stable_id),
                "name": raw_asset.get("name"),
                "asset_type": raw_asset.get("asset_type"),
                "identifier": raw_asset.get("identifier"),
                "location": raw_asset.get("location"),
                "provider": raw_asset.get("provider"),
                "account_ref": raw_asset.get("account_ref"),
                "region": raw_asset.get("region"),
                "environment": raw_asset.get("environment"),
                "finding_ids": [],
            },
        )
        finding_id = str(finding.get("canonical_id") or finding.get("id") or "").strip()
        finding_ids = asset["finding_ids"]
        if isinstance(finding_ids, list) and finding_id and finding_id not in finding_ids:
            finding_ids.append(finding_id)
    for asset in assets.values():
        finding_ids = asset["finding_ids"]
        if isinstance(finding_ids, list):
            asset["finding_ids"] = sorted(str(item) for item in finding_ids)
    return [assets[key] for key in sorted(assets)]


def _build_mcp_runtime_diff(report: AIBOMReport) -> dict | None:
    """Compare configured servers against observed/runtime evidence."""
    introspection_results = {
        item.get("server_name"): item for item in (report.introspection_data or {}).get("results", []) if item.get("server_name")
    }
    runtime_used: dict[str, set[str]] = {}
    for finding in report.runtime_correlation.get("correlated_findings", []) if report.runtime_correlation else []:
        server_name = finding.get("server_name")
        tool_name = finding.get("tool_name")
        if server_name and tool_name:
            runtime_used.setdefault(server_name, set()).add(tool_name)

    if not introspection_results and not runtime_used:
        return None

    server_diffs: list[dict] = []
    for agent in report.agents:
        for server in agent.mcp_servers:
            if not server.is_mcp_surface:
                continue
            intro = introspection_results.get(server.name, {})
            observed_tools = {tool.name for tool in server.tools}
            used_tools = sorted(runtime_used.get(server.name, set()))
            server_diffs.append(
                {
                    "agent_name": agent.name,
                    "agent_stable_id": agent.stable_id,
                    "server_name": server.name,
                    "server_stable_id": server.stable_id,
                    "transport": server.transport.value,
                    "auth_mode": intro.get("auth_mode", server.auth_mode),
                    "configured_fingerprint": intro.get("configured_fingerprint", server.fingerprint),
                    "runtime_fingerprint": intro.get("runtime_fingerprint"),
                    "configured_tool_count": intro.get("configured_tool_count", len(server.tools)),
                    "observed_tool_count": intro.get("tool_count", len(server.tools)),
                    "configured_resource_count": intro.get("configured_resource_count", len(server.resources)),
                    "observed_resource_count": intro.get("resource_count", len(server.resources)),
                    "configured_prompt_count": intro.get("configured_prompt_count", len(server.prompts)),
                    "observed_prompt_count": intro.get("prompt_count", len(server.prompts)),
                    "tools_added": intro.get("tools_added", []),
                    "tools_removed": intro.get("tools_removed", []),
                    "resources_added": intro.get("resources_added", []),
                    "resources_removed": intro.get("resources_removed", []),
                    "prompts_added": intro.get("prompts_added", []),
                    "prompts_removed": intro.get("prompts_removed", []),
                    "capability_risk_score": intro.get("capability_risk_score", 0.0),
                    "capability_risk_level": intro.get("capability_risk_level", "low"),
                    "capability_counts": intro.get("capability_counts", {}),
                    "capability_tools": intro.get("capability_tools", {}),
                    "dangerous_combinations": intro.get("dangerous_combinations", []),
                    "risk_justification": intro.get("risk_justification", ""),
                    "tool_risk_profiles": intro.get("tool_risk_profiles", []),
                    "tool_schema_findings": intro.get(
                        "tool_schema_findings",
                        sorted({finding for tool in server.tools for finding in tool.schema_findings}),
                    ),
                    "tool_schema_rule_findings": intro.get(
                        "tool_schema_rule_findings",
                        [finding for tool in server.tools for finding in tool.schema_rule_findings],
                    ),
                    "resource_findings": intro.get(
                        "resource_findings",
                        sorted({finding for resource in server.resources for finding in resource.content_findings}),
                    ),
                    "prompt_findings": intro.get(
                        "prompt_findings",
                        sorted({finding for prompt in server.prompts for finding in prompt.content_findings}),
                    ),
                    "max_tool_risk_score": max(
                        [item.get("risk_score", 0) for item in intro.get("tool_risk_profiles", [])]
                        or [tool.risk_score for tool in server.tools]
                        or [0]
                    ),
                    "max_resource_risk_score": max((resource.risk_score for resource in server.resources), default=0),
                    "max_prompt_risk_score": max((prompt.risk_score for prompt in server.prompts), default=0),
                    "runtime_used_tools": used_tools,
                    "observed_not_used_tools": sorted(observed_tools - set(used_tools)),
                    "configured_vs_observed_changed": bool(
                        intro.get("has_drift")
                        or intro.get("configured_fingerprint")
                        and intro.get("runtime_fingerprint")
                        and intro.get("configured_fingerprint") != intro.get("runtime_fingerprint")
                    ),
                    "observed_vs_runtime_gap": bool(observed_tools - set(used_tools)),
                    "has_runtime_usage": bool(used_tools),
                }
            )

    return {
        "summary": {
            "servers_with_introspection": sum(1 for diff in server_diffs if diff["runtime_fingerprint"]),
            "servers_changed": sum(1 for diff in server_diffs if diff["configured_vs_observed_changed"]),
            "servers_with_runtime_usage": sum(1 for diff in server_diffs if diff["has_runtime_usage"]),
            "runtime_used_tools": sum(len(diff["runtime_used_tools"]) for diff in server_diffs),
        },
        "servers": server_diffs,
    }


def _blast_radius_json_entry(
    br: BlastRadius,
    finding: Finding,
    rank: int,
    exposure_path: dict[str, Any],
) -> dict[str, Any]:
    """Build one blast_radius JSON row from a unified Finding plus legacy BlastRadius fields."""
    from agent_bom.graph.reachability_truth import assess_reachability

    asset = finding.asset
    reach = assess_reachability(
        graph_reachable=getattr(br, "graph_reachable", None),
        symbol_reachability=getattr(br, "symbol_reachability", None),
        dependency_reachable=getattr(br, "dependency_reachable", None),
        direct_dependency=br.package.is_direct,
        affected_agents=bool(br.affected_agents),
        exposed_credentials=bool(br.exposed_credentials),
        exposed_tools=bool(br.exposed_tools),
        declaration_only=br.package.reachability_evidence == "declaration_only",
        match_confidence_tier=br.vulnerability.match_confidence_tier,
    )
    return {
        "schema_version": BLAST_RADIUS_SCHEMA_VERSION,
        # The blast-radius block is a compatibility projection of this exact unified finding.  Preserve its identity so API consumers do not
        # materialize a second anonymous row for the same CVE/package/asset.
        "canonical_id": finding.canonical_id,
        "asset": {
            "name": asset.name,
            "asset_type": asset.asset_type,
            "identifier": asset.identifier,
            "location": asset.location,
            "stable_id": asset.stable_id,
            "canonical_id": asset.canonical_id,
            "source_ids": asset.source_ids,
            "provider": asset.provider,
            "account_ref": asset.account_ref,
            "region": asset.region,
            "environment": asset.environment,
        },
        **({"exposure_path_id": exposure_path["id"], "exposure_path_rank": rank}),
        **({"package_name": br.package.name, "package_version": br.package.version, "package_stable_id": br.package.stable_id}),
        "package_canonical_id": br.package.canonical_id,
        **blast_radius_output_tags(br, finding),
        "risk_score": br.risk_score,
        "reachability": reach.verdict,
        "reachability_basis": list(reach.basis),
        "actionable": br.is_actionable,
        "vulnerability_id": finding.cve_id or br.vulnerability.id,
        "severity": br.vulnerability.severity.value,
        "severity_label": _severity_label(br.vulnerability.severity, br.vulnerability.severity_source),
        **severity_provenance_fields(br.vulnerability),
        "severity_state": _severity_state(br.vulnerability.severity),
        "advisory_sources": br.vulnerability.all_advisory_sources,
        "primary_advisory_source": (br.vulnerability.all_advisory_sources[0] if br.vulnerability.all_advisory_sources else None),
        "advisory_coverage_state": br.vulnerability.advisory_coverage_state,
        "match_confidence_tier": br.vulnerability.match_confidence_tier,
        "cvss_score": br.vulnerability.cvss_score,
        **vulnerability_enrichment_metadata(br.vulnerability),
        "exploit_likelihood": br.vulnerability.exploit_likelihood,
        "published_at": br.vulnerability.published_at,
        "modified_at": br.vulnerability.modified_at,
        "nvd_status": br.vulnerability.nvd_status,
        **_vex_fields(br.vulnerability),
        "suppressed": getattr(br, "suppressed", False),
        "suppression_id": getattr(br, "suppression_id", None),
        "suppression_state": getattr(br, "suppression_state", None),
        "suppression_reason": getattr(br, "suppression_reason", None),
        "unsuppressed_risk_score": getattr(br, "unsuppressed_risk_score", None),
        "compliance_tags": br.vulnerability.compliance_tags,
        "package": f"{br.package.name}@{br.package.version}",
        "ecosystem": br.package.ecosystem,
        "layer_attribution": [_package_occurrence_to_dict(occ) for occ in br.layer_attribution],
        "introduced_in_layer": (_package_occurrence_to_dict(br.package.primary_occurrence) if br.package.primary_occurrence else None),
        "package_discovery_provenance": package_discovery_provenance(br.package),
        "package_version_provenance": package_version_provenance(br.package),
        "is_malicious": br.package.is_malicious,
        "malicious_reason": br.package.malicious_reason,
        **package_basis_fields(br.package.malicious_reason, br.package.is_malicious),
        "scorecard_score": br.package.scorecard_score,
        "scorecard_repo": br.package.scorecard_repo,
        "scorecard_lookup_state": br.package.scorecard_lookup_state,
        "affected_agents": [a.name for a in br.affected_agents],
        "affected_agent_ids": [a.canonical_id for a in br.affected_agents],
        "affected_servers": [s.name for s in br.affected_servers],
        "exposed_credentials": br.exposed_credentials,
        "exposed_tools": [t.name for t in br.exposed_tools],
        "phantom_tools": [t.name for t in getattr(br, "phantom_tools", []) or []],
        "framework_tags": framework_qualified_blast_radius_tags(br),
        "impact_category": getattr(br, "impact_category", "unknown"),
        "cvss_vector": getattr(br.vulnerability, "cvss_vector", None),
        "attack_vector": getattr(br.vulnerability, "attack_vector", None),
        "attack_complexity": getattr(br.vulnerability, "attack_complexity", None),
        "privileges_required": getattr(br.vulnerability, "privileges_required", None),
        "user_interaction": getattr(br.vulnerability, "user_interaction", None),
        "network_exploitable": getattr(br.vulnerability, "network_exploitable", False),
        "triage_priority": fused_triage_priority(
            severity=(br.vulnerability.severity.value if hasattr(br.vulnerability.severity, "value") else str(br.vulnerability.severity)),
            is_kev=bool(br.vulnerability.is_kev),
            epss_score=getattr(br.vulnerability, "epss_score", None),
            network_exploitable=bool(getattr(br.vulnerability, "network_exploitable", False)),
            impact_category=getattr(br, "impact_category", None),
            reachable=getattr(br, "graph_reachable", None),
            exposed_credential_count=len(br.exposed_credentials),
            exposed_tool_count=len(br.exposed_tools),
        ),
        "all_server_credentials": getattr(br, "all_server_credentials", []),
        "attack_vector_summary": getattr(br, "attack_vector_summary", None),
        "fixed_version": _forward_fixed_version(br.vulnerability.fixed_version, br.package.version, br.package.ecosystem),
        "vendor_severity": getattr(br.vulnerability, "vendor_severity", None),
        "cvss_severity": getattr(br.vulnerability, "cvss_severity", None),
        "ai_risk_context": br.ai_risk_context,
        "ai_summary": br.ai_summary,
        "hop_depth": getattr(br, "hop_depth", 1),
        "delegation_chain": getattr(br, "delegation_chain", []),
        "transitive_agents": getattr(br, "transitive_agents", []),
        "transitive_credentials": getattr(br, "transitive_credentials", []),
        "transitive_risk_score": getattr(br, "transitive_risk_score", 0.0),
        "dependency_reachable": getattr(br, "dependency_reachable", None),
        "dependency_min_hop_distance": getattr(br, "dependency_min_hop_distance", None),
        "dependency_reachable_from_agents": getattr(br, "dependency_reachable_from_agents", []),
        "graph_reachable": getattr(br, "graph_reachable", None),
        "graph_min_hop_distance": getattr(br, "graph_min_hop_distance", None),
        "graph_reachable_from_agents": getattr(br, "graph_reachable_from_agents", []),
        "symbol_reachability": getattr(br, "symbol_reachability", None),
        "reachable_affected_symbols": getattr(br, "reachable_affected_symbols", []),
        "symbol_reachability_reason": getattr(br, "symbol_reachability_reason", None),
        "symbol_reachability_tainted_argument": getattr(br, "symbol_reachability_tainted_argument", None),
        "runtime_dependency_chain": getattr(br, "runtime_dependency_chain", []),
    }


def _cve_pairs_and_exposure_paths(report: AIBOMReport) -> tuple[list[tuple[Finding, BlastRadius]], list[dict[str, Any]]]:
    cve_pairs = list(zip(cve_findings(report, report.blast_radii), report.blast_radii, strict=True)) if report.blast_radii else []
    exposure_paths = [exposure_path_for_report_finding(finding, br=br, rank=rank) for rank, (finding, br) in enumerate(cve_pairs, start=1)]
    return cve_pairs, exposure_paths


def _blast_radius_rows(cve_pairs: list[tuple[Finding, BlastRadius]], exposure_paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_blast_radius_json_entry(br, finding, rank, exposure_paths[rank - 1]) for rank, (finding, br) in enumerate(cve_pairs, start=1)]


def _export_findings_json(report: AIBOMReport) -> list[dict[str, Any]]:
    """Unified findings as exported, before prompt-scan / browser-extension rows are appended."""
    from agent_bom.output.finding_views import anchor_first_seen, apply_workload_runtime_evidence_for_export

    export_findings = apply_workload_runtime_evidence_for_export(list(report.to_findings()))
    # Scan completion is the authoritative first-observation time for a fresh scan's findings — one
    # source of truth for the report, the API job result, and every export that shows an SLA.
    anchor_first_seen(export_findings, report)
    return stamp_finding_node_ids([finding.to_dict() for finding in export_findings])


def _vex_fields(vuln) -> dict[str, Any]:
    return {
        "vex_status": vuln.vex_status,
        "vex_justification": vuln.vex_justification,
        "vex_source": vuln.vex_source,
        "vex_statement_id": vuln.vex_statement_id,
        "vex_suppressed": is_vex_suppressed(vuln),
    }


# Report sections copied through, in output order, only when present.
_OPTIONAL_REPORT_SECTIONS: tuple[tuple[str, str], ...] = (
    ("model_files", "model_files"),
    ("model_manifests", "model_manifests"),
    ("model_provenance", "model_provenance"),
    ("model_hash_verification", "model_hash_verification_data"),
    ("model_supply_chain", "model_supply_chain_data"),
    ("enforcement", "enforcement_data"),
    ("context_graph", "context_graph_data"),
    ("license_report", "license_report"),
    ("vex", "vex_data"),
    ("toxic_combinations", "toxic_combinations"),
    ("prioritized_findings", "prioritized_findings"),
    ("sast", "sast_data"),
    ("iac_findings", "iac_findings_data"),
    ("kubernetes_inventory", "kubernetes_inventory_data"),
)


def _add_comparison_context(report: AIBOMReport, result: dict[str, Any]) -> None:
    if report.project_inventory_data:
        result["project_inventory"] = report.project_inventory_data
    elif scope_id := scan_target_scope_id(report):
        result["comparison_scope_id"] = scope_id
    if report.repo_trust_data:
        result["repo_trust"] = report.repo_trust_data
        # Expose trust beside the folder tree for the graph overlay and UI.
        inventory = result.get("project_inventory")
        if isinstance(inventory, dict) and "repo_trust" not in inventory:
            inventory = dict(inventory)
            inventory["repo_trust"] = report.repo_trust_data
            result["project_inventory"] = inventory


def to_json(report: AIBOMReport) -> dict:
    """Convert report to JSON-serializable dict."""
    ai_bom_entities = _build_ai_bom_entities_snapshot(report)
    inventory_snapshot = _build_inventory_snapshot(report)
    mcp_runtime_diff = _build_mcp_runtime_diff(report)
    from agent_bom.mitre_fetch import get_catalog_metadata
    from agent_bom.scorecard import summarize_scorecard_coverage

    all_packages = [pkg for agent in report.agents for server in agent.mcp_servers for pkg in server.packages]
    cve_pairs, exposure_paths = _cve_pairs_and_exposure_paths(report)
    unified_findings = _export_findings_json(report)
    asset_inventory = _build_asset_inventory(unified_findings)
    finding_summary = _build_finding_summary(unified_findings)
    from agent_bom.evidence.scan_run import effective_scan_run

    scan_run = effective_scan_run(report)
    result = {
        "schema_version": SCAN_REPORT_SCHEMA_VERSION,
        "canonical_id_schema_version": CANONICAL_ID_SCHEMA_VERSION,
        "document_type": "AI-BOM",
        "spec_version": SCAN_REPORT_SCHEMA_VERSION,
        "scan_id": report.scan_id,
        "ai_bom_version": report.tool_version,
        "generated_at": report.generated_at.isoformat(),
        "scan_run": {
            "schema_version": SCAN_RUN_SCHEMA_VERSION,
            "scan_id": report.scan_id,
            "generated_at": report.generated_at.isoformat(),
            "source_count": len(report.scan_sources),
            **scan_run.to_dict(),
        },
        "warnings": scan_run.warnings,
        "scan_sources": report.scan_sources,
        "codeowners": dict(report.codeowners) if isinstance(report.codeowners, dict) else list(report.codeowners),
        "has_mcp_context": report.has_mcp_context,
        "has_agent_context": report.has_agent_context,
        "framework_catalogs": {
            "mitre_attack": get_catalog_metadata(),
        },
        "ai_bom_entities": {
            "schema_version": "1.0",
            **ai_bom_entities,
        },
        "packages": ai_bom_entities.get("packages", []),
        "summary": report_summary(
            report,
            unique_packages=len(ai_bom_entities.get("packages", [])),
            finding_summary=finding_summary,
            unique_assets=len(asset_inventory),
        ),
        "finding_summary": finding_summary,
        "assets": asset_inventory,
        "coverage_warnings": list(report.coverage_warnings),
        "inventory_snapshot": inventory_snapshot,
        "agents": agents_json(report),
        "blast_radius": _blast_radius_rows(cve_pairs, exposure_paths),
        "exposure_paths": {
            "schema_version": "1",
            "source": "blast_radius_output",
            "path_count": sum(1 for path in exposure_paths if not path.get("suppressed")),
            "suppressed_path_count": sum(1 for path in exposure_paths if path.get("suppressed")),
            "paths": exposure_paths,
        },
        "findings": unified_findings,
        "threat_framework_summary": _build_framework_summary(report.blast_radii),
        "scorecard_summary": summarize_scorecard_coverage(all_packages).to_dict(),
        "remediation_plan": _build_remediation_json(report),
    }
    # AI enrichment fields (only when present)
    if report.executive_summary:
        result["executive_summary"] = report.executive_summary
    if report.ai_threat_chains:
        result["ai_threat_chains"] = report.ai_threat_chains
    if report.mcp_config_analysis:
        result["mcp_config_analysis"] = report.mcp_config_analysis
    if report.ai_enrichment_metadata:
        result["ai_enrichment_metadata"] = report.ai_enrichment_metadata
    if report.ai_finding_assessments:
        result["ai_finding_assessments"] = [assessment.model_dump(mode="json") for assessment in report.ai_finding_assessments]

    # Skill security audit (only when skill files were scanned)
    if report.skill_audit_data:
        result["skill_audit"] = report.skill_audit_data

    # Trust assessment (only when skill files were scanned)
    if report.trust_assessment_data:
        result["trust_assessment"] = report.trust_assessment_data

    if report.prompt_scan_data:
        result["prompt_scan"] = report.prompt_scan_data
    _append_side_findings(unified_findings, report)

    for key, attr in _OPTIONAL_REPORT_SECTIONS:
        if value := getattr(report, attr):
            result[key] = value

    if report.cloud_inventory_data is not None:
        result["cloud_inventory"] = report.cloud_inventory_data

    if report.aws_organization_data:
        result["aws_organization"] = report.aws_organization_data
    if report.side_scan_results_data:
        result["side_scan_results"] = report.side_scan_results_data

    if report.identity_discovery_data:
        result["identity_discovery"] = report.identity_discovery_data

    if report.cloud_audit_trail_data:
        result["cloud_audit_trail"] = report.cloud_audit_trail_data

    if report.cis_benchmark_data:
        from agent_bom.cloud.cis_remediation import fail_closed_cis_bundle

        result["cis_benchmark"] = fail_closed_cis_bundle(report.cis_benchmark_data, cloud="aws")

    if report.snowflake_cis_benchmark_data:
        from agent_bom.cloud.cis_remediation import fail_closed_cis_bundle

        result["snowflake_cis_benchmark"] = fail_closed_cis_bundle(report.snowflake_cis_benchmark_data, cloud="snowflake")
    if report.snowflake_object_graph_data:
        result["snowflake_object_graph"] = report.snowflake_object_graph_data
    if report.snowflake_login_anomalies_data:
        result["snowflake_login_anomalies"] = report.snowflake_login_anomalies_data
    if report.snowflake_exfil_graph_data:
        result["snowflake_exfil_graph"] = report.snowflake_exfil_graph_data
    if report.snowflake_auth_posture_data:
        result["snowflake_auth_posture"] = report.snowflake_auth_posture_data
    if report.snowflake_services_data:
        result["snowflake_services"] = report.snowflake_services_data
    if report.snowflake_pipeline_data:
        result["snowflake_pipeline"] = report.snowflake_pipeline_data
    if report.snowflake_integrations_data:
        result["snowflake_integrations"] = report.snowflake_integrations_data
    if report.snowflake_external_data_data:
        result["snowflake_external_data"] = report.snowflake_external_data_data
    if report.snowflake_governance_data:
        result["snowflake_governance"] = report.snowflake_governance_data
    if report.snowflake_activity_data:
        result["snowflake_activity"] = report.snowflake_activity_data

    if report.azure_cis_benchmark_data:
        from agent_bom.cloud.cis_remediation import fail_closed_cis_bundle

        result["azure_cis_benchmark"] = fail_closed_cis_bundle(report.azure_cis_benchmark_data, cloud="azure")

    if report.gcp_cis_benchmark_data:
        from agent_bom.cloud.cis_remediation import fail_closed_cis_bundle

        result["gcp_cis_benchmark"] = fail_closed_cis_bundle(report.gcp_cis_benchmark_data, cloud="gcp")

    if report.databricks_security_data:
        # Canonical vendor-best-practice key; Databricks has no official CIS benchmark. ``databricks_cis_benchmark`` is retained as a
        # deprecated alias (identical payload) for existing CIS-named consumers.
        result["databricks_security"] = report.databricks_security_data
        result["databricks_cis_benchmark"] = report.databricks_security_data

    if report.aisvs_benchmark_data:
        result["aisvs_benchmark"] = report.aisvs_benchmark_data

    # Graph toxic-combination findings (also folded into the unified ``findings``
    # block above); surfaced here as a standalone block for discoverability.
    if report.toxic_combination_findings_data:
        result["toxic_combinations_graph"] = {
            "schema_version": "1",
            "source": "graph-toxic-combination",
            "count": len(report.toxic_combination_findings_data),
            "findings": report.toxic_combination_findings_data,
        }

    # CIEM over-privilege right-sizing (also folded into the unified ``findings``
    # block above); surfaced standalone for discoverability by the exec read.
    if report.ciem_over_privilege_findings_data:
        result["ciem_over_privilege"] = {
            "schema_version": "1",
            "source": "graph-ciem-rightsizing",
            "count": len(report.ciem_over_privilege_findings_data),
            "findings": report.ciem_over_privilege_findings_data,
        }

    if report.runtime_correlation:
        result["runtime_correlation"] = report.runtime_correlation
    if report.delta_data:
        result["delta"] = report.delta_data
    if report.scan_performance_data:
        result["scan_performance"] = report.scan_performance_data
    result.update({"vuln_data_freshness": report.vuln_data_freshness} if report.vuln_data_freshness else {})
    result.update(possibly_affected_json(report))
    if report.runtime_session_graph:
        result["runtime_session_graph"] = report.runtime_session_graph
    if mcp_runtime_diff:
        result["mcp_runtime_diff"] = mcp_runtime_diff

    # Training pipeline lineage + dataset cards
    if report.training_pipelines:
        result["training_pipelines"] = report.training_pipelines
    if report.dataset_cards:
        result["dataset_cards"] = report.dataset_cards
    if report.serving_configs:
        result["serving_configs"] = report.serving_configs
    if report.browser_extensions:
        result["browser_extensions"] = report.browser_extensions
    if report.endpoint_inventory_data:
        result["endpoint_inventory"] = report.endpoint_inventory_data
    if report.ai_inventory_data:
        result["ai_inventory"] = report.ai_inventory_data
    _add_comparison_context(report, result)
    if report.introspection_data:
        result["introspection"] = report.introspection_data
    if report.health_check_data:
        result["health_check"] = report.health_check_data

    if report.vector_db_scan_data:
        result["vector_db_scan"] = report.vector_db_scan_data
    if report.gpu_infra_data:
        result["gpu_infra"] = report.gpu_infra_data

    # Posture scorecard
    from agent_bom.posture import (
        compute_credential_risk_ranking,
        compute_incident_correlation,
        compute_posture_scorecard,
    )

    scorecard = compute_posture_scorecard(report)
    result["posture_scorecard"] = scorecard.to_dict()
    result["posture_grade"] = scorecard.grade
    result["posture_grade_label"] = scorecard.grade_label
    result["credential_risk_ranking"] = compute_credential_risk_ranking(report)
    result["incident_correlation"] = compute_incident_correlation(report)

    return prepare_iac_occurrences(result)


def redact_json_payload(report_json: dict[str, Any]) -> dict[str, Any]:
    """Redact an existing canonical report projection for public output."""
    data = sanitize_sensitive_payload(prepare_iac_path_redaction(report_json))
    if isinstance(data, dict):
        return data
    return {"document_type": "AI-BOM", "redaction_error": "report sanitizer returned a non-object payload"}


def to_redacted_json(
    report: AIBOMReport,
    *,
    report_json: dict[str, Any] | None = None,
    report_format: str = "legacy",
) -> dict[str, Any]:
    """Return a JSON report payload safe for stdout and on-disk export.

    ``report_json`` lets finalized scan paths reuse their canonical projection;
    direct callers retain the original build-and-redact behavior.
    ``report_format="v2"`` returns schema 2.0 (see :mod:`agent_bom.output.report_packing`).
    """
    redacted = redact_json_payload(report_json if report_json is not None else to_json(report))
    return pack_report(redacted) if report_format == "v2" else redacted


def export_json(
    report: AIBOMReport,
    output_path: str,
    *,
    report_json: dict[str, Any] | None = None,
    report_format: str = "legacy",
) -> None:
    """Export report as redacted JSON, redacting each part as it is written.

    Byte-identical to dumping :func:`to_redacted_json` with ``indent=2`` and the
    same ``report_format``, without holding a redacted copy of the whole report
    beside the original.
    """
    write_json_file(
        _redaction_source(report, report_json, report_format), output_path, expand=StreamingRedaction().expand, context=(None, 0)
    )


def write_redacted_json(
    report: AIBOMReport,
    fh: TextIO,
    *,
    report_json: dict[str, Any] | None = None,
    newline: bool = True,
    report_format: str = "legacy",
) -> None:
    """Stream the redacted report to ``fh``; the bytes equal ``json.dumps(to_redacted_json(...), indent=2)``."""
    write_json_document(
        _redaction_source(report, report_json, report_format), fh, expand=StreamingRedaction().expand, context=(None, 0), newline=newline
    )


def _redaction_source(report: AIBOMReport, report_json: dict[str, Any] | None, report_format: str = "legacy") -> dict[str, Any]:
    source = prepare_iac_path_redaction(report_json if report_json is not None else to_json(report))
    return pack_report(source) if report_format == "v2" else source
