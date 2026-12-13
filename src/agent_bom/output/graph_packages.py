"""Version-specific package evidence shared by graph badges and edges."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agent_bom.asset_provenance import package_version_provenance
from agent_bom.graph import SEVERITY_RANK as _SEVERITY_RANK
from agent_bom.output.finding_views import package_graph_node_id as _package_node_id
from agent_bom.output.graph_policy import _PackageVulnSummary, _summarize_package_vulns

if TYPE_CHECKING:
    from agent_bom.models import MCPServer, Package


@dataclass
class PackageEvidence:
    package: Package
    findings: list[dict]
    summary: _PackageVulnSummary


@dataclass
class PackageGraph:
    by_key: dict[tuple[str, str, str], list[dict]]
    collapse_cves: bool
    include_cve_nodes: bool
    edges: dict[str, dict[str, Any]] = field(default_factory=dict)
    seen_cves: set[str] = field(default_factory=set)

    def for_server(self, agent_name: str, srv: MCPServer) -> dict[str, PackageEvidence]:
        """Match the same version and keep one occurrence per rendered package."""
        matched: dict[str, PackageEvidence] = {}
        for pkg in srv.packages:
            key = (pkg.name, pkg.ecosystem, pkg.version)
            findings = self.by_key.get(key)
            if not findings:
                continue
            pid = _package_node_id(*key, agent_name=agent_name, server_name=srv.name, scoped=self.collapse_cves, purl=pkg.purl)
            if pid not in matched:
                matched[pid] = PackageEvidence(pkg, findings, _summarize_package_vulns(findings))
        return matched

    def append(self, elements: list[dict], sid: str, pkg_edge_type: str, matched: dict[str, PackageEvidence]) -> None:
        for pid, evidence in matched.items():
            pkg = evidence.package
            if pid in self.edges:
                occurrence = json.dumps(package_version_provenance(pkg))
                edge = {"source": sid, "target": pid, "type": pkg_edge_type, **self.edges[pid], "versionProvenance": occurrence}
                elements.append({"data": edge})
                continue

            package_vulns = evidence.findings
            vuln_summary = evidence.summary
            vc = int(vuln_summary["vulnCount"])
            vuln_ids = list(vuln_summary["vulnIds"])
            max_severity = str(vuln_summary["maxSeverity"])
            summary_label = f"{pkg.name}\n{pkg.version}"
            if self.collapse_cves and vc:
                summary_label = f"{pkg.name}@{pkg.version}\n{vuln_summary['summaryText']} • {vc} CVEs"
            version_provenance = package_version_provenance(pkg)
            elements.append(
                {
                    "data": {
                        "id": pid,
                        "label": summary_label,
                        "type": "pkg_vuln",
                        "tip": (
                            f"Package: {pkg.name}\n"
                            f"Version: {pkg.version}\n"
                            f"Ecosystem: {pkg.ecosystem}\n"
                            f"Vulnerabilities: {vc if vc else '(via blast radius)'}\n"
                            f"Highest severity: {max_severity}"
                        ),
                        "ecosystem": pkg.ecosystem,
                        "version": pkg.version,
                        "versionSource": version_provenance.get("version_source", "unknown"),
                        "versionConfidence": version_provenance.get("confidence", "unknown"),
                        "versionProvenance": json.dumps(version_provenance),
                        "vulnIds": json.dumps(vuln_ids),
                        "vulnCount": vc,
                        "maxSeverity": max_severity,
                        "criticalCount": vuln_summary["counts"]["critical"],
                        "highCount": vuln_summary["counts"]["high"],
                        "mediumCount": vuln_summary["counts"]["medium"],
                        "lowCount": vuln_summary["counts"]["low"],
                        "unknownCount": vuln_summary["counts"]["unknown"],
                        "collapsedCves": self.collapse_cves,
                        "cveList": json.dumps(package_vulns),
                        "searchText": " ".join([pkg.name, pkg.version, pkg.ecosystem, *vuln_ids]).lower(),
                    }
                }
            )
            self.edges[pid] = {"maxSeverity": max_severity, "vulnCount": vc}
            edge = {"source": sid, "target": pid, "type": pkg_edge_type, "versionProvenance": json.dumps(version_provenance)}
            elements.append({"data": {**edge, **self.edges[pid]}})

            if self.include_cve_nodes and not self.collapse_cves:
                self._append_cves(elements, pid, package_vulns)

    def _append_cves(self, elements: list[dict], pid: str, package_vulns: list[dict]) -> None:
        for vuln_info in package_vulns:
            cve_id = f"vuln:{vuln_info['id']}"
            if cve_id not in self.seen_cves:
                self.seen_cves.add(cve_id)
                sev = vuln_info["severity"]
                severity_weight = _SEVERITY_RANK.get(sev, 1)
                elements.append(
                    {
                        "data": {
                            "id": cve_id,
                            "label": f"{vuln_info['id']}\n{sev.upper()}",
                            "type": "cve",
                            "kind": "cve",
                            "tip": (f"{vuln_info['id']}\nSeverity: {sev}\n{vuln_info['summary']}"),
                            "severity": sev,
                            "severityClass": f"cve_{sev}",
                            "severityWeight": severity_weight,
                            "cvssScore": vuln_info.get("cvss_score", 0),
                            "summary": vuln_info.get("summary", ""),
                            "fixVersion": vuln_info.get("fix_version", ""),
                            "owaspTags": vuln_info.get("owasp_tags", []),
                            "atlasTags": vuln_info.get("atlas_tags", []),
                            "nistAiRmfTags": vuln_info.get("nist_ai_rmf_tags", []),
                            "owaspMcpTags": vuln_info.get("owasp_mcp_tags", []),
                            "owaspAgenticTags": vuln_info.get("owasp_agentic_tags", []),
                            "euAiActTags": vuln_info.get("eu_ai_act_tags", []),
                        }
                    }
                )
            # Edge: package → CVE
            elements.append({"data": {"source": pid, "target": cve_id, "type": "affects"}})
