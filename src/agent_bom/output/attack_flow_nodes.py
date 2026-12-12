"""Stateful attack-flow node assembly; ordering and positions are stable."""

# Column X positions for left-to-right layout
_X_CVE = 0
_X_PACKAGE = 350
_X_SERVER = 700
_X_AGENT = 1050
_X_CREDENTIAL = 1050
_X_TOOL = 1050
_Y_SPACING = 120
_Y_BRANCH_OFFSET = 60


def _severity_color(severity: str) -> str:
    """Return a hex color for the severity level."""
    return {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#eab308",
        "low": "#3b82f6",
    }.get(severity.lower(), "#71717a")


class AttackFlowBuilder:
    """Accumulate one blast-radius chain at a time with shared deduplication."""

    def __init__(self, agents: list[dict]):
        # Build agent lookup for metadata
        self.agent_lookup: dict[str, dict] = {}
        for a in agents:
            self.agent_lookup[a.get("name", "")] = a

        # Collect unique entities
        self.nodes: list[dict] = []
        self.edges: list[dict] = []
        self.seen_nodes: set[str] = set()

        # Track unique entities for stats
        self.unique_cves: set[str] = set()
        self.unique_packages: set[str] = set()
        self.unique_servers: set[str] = set()
        self.unique_agents: set[str] = set()
        self.unique_credentials: set[str] = set()
        self.unique_tools: set[str] = set()
        self.severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        # Y position trackers per column
        self.y_cve = 0
        self.y_package = 0
        self.y_server = 0
        self.y_agent = 0
        self.y_credential = 0
        self.y_tool = 0

    def add(self, br: dict) -> None:
        vuln_id = br.get("vulnerability_id", "unknown")
        sev = br.get("severity", "low").lower()
        pkg_str = br.get("package", "unknown")
        ecosystem = br.get("ecosystem", "")

        # Parse package string "name@version"
        if "@" in pkg_str and not pkg_str.startswith("@"):
            pkg_name, pkg_version = pkg_str.rsplit("@", 1)
        elif pkg_str.startswith("@") and pkg_str.count("@") >= 2:
            # Scoped package like @scope/name@version
            at_idx = pkg_str.index("@", 1)
            pkg_name = pkg_str[:at_idx]
            pkg_version = pkg_str[at_idx + 1 :]
        else:
            pkg_name = pkg_str
            pkg_version = ""

        cve_id = self._add_vulnerability(br, vuln_id, sev)
        pkg_id = self._add_package(br, pkg_str, pkg_name, pkg_version, ecosystem)
        # CVE → Package edge
        edge_cp = f"e:{cve_id}->{pkg_id}"
        if edge_cp not in self.seen_nodes:
            self.seen_nodes.add(edge_cp)
            self.edges.append(
                {
                    "id": edge_cp,
                    "source": cve_id,
                    "target": pkg_id,
                    "type": "smoothstep",
                    "animated": True,
                    "style": {"stroke": _severity_color(sev)},
                }
            )

        self._add_servers(br, pkg_id)
        self._add_agents(br)
        self._add_credentials(br)
        self._add_tools(br)

    def _add_vulnerability(self, br: dict, vuln_id: str, sev: str) -> str:
        # CVE node
        cve_id = f"cve:{vuln_id}"
        if cve_id not in self.seen_nodes:
            self.seen_nodes.add(cve_id)
            self.unique_cves.add(vuln_id)
            self.severity_counts[sev] = self.severity_counts.get(sev, 0) + 1
            self.nodes.append(
                {
                    "id": cve_id,
                    "type": "attackFlowNode",
                    "position": {"x": _X_CVE, "y": self.y_cve},
                    "data": {
                        "nodeType": "cve",
                        "label": vuln_id,
                        "severity": sev,
                        "cvss_score": br.get("cvss_score"),
                        "epss_score": br.get("epss_score"),
                        "is_kev": br.get("is_kev", False),
                        "risk_score": br.get("risk_score"),
                        "fixed_version": br.get("fixed_version"),
                        "owasp_tags": br.get("owasp_tags", []),
                        "atlas_tags": br.get("atlas_tags", []),
                        "nist_ai_rmf_tags": br.get("nist_ai_rmf_tags", []),
                        "owasp_mcp_tags": br.get("owasp_mcp_tags", []),
                        "owasp_agentic_tags": br.get("owasp_agentic_tags", []),
                        "eu_ai_act_tags": br.get("eu_ai_act_tags", []),
                    },
                }
            )
            self.y_cve += _Y_SPACING

        return cve_id

    def _add_package(self, br: dict, pkg_str: str, pkg_name: str, pkg_version: str, ecosystem: str) -> str:
        # Package node
        pkg_id = f"pkg:{pkg_str}"
        if pkg_id not in self.seen_nodes:
            self.seen_nodes.add(pkg_id)
            self.unique_packages.add(pkg_str)
            raw_version_provenance = br.get("package_version_provenance")
            version_provenance: dict = raw_version_provenance if isinstance(raw_version_provenance, dict) else {}
            self.nodes.append(
                {
                    "id": pkg_id,
                    "type": "attackFlowNode",
                    "position": {"x": _X_PACKAGE, "y": self.y_package},
                    "data": {
                        "nodeType": "package",
                        "label": pkg_name,
                        "version": pkg_version,
                        "ecosystem": ecosystem,
                        "version_provenance": version_provenance,
                        "version_source": version_provenance.get("version_source"),
                        "version_confidence": version_provenance.get("confidence"),
                    },
                }
            )
            self.y_package += _Y_SPACING

        return pkg_id

    def _add_servers(self, br: dict, pkg_id: str) -> None:
        # Server self.nodes
        for srv_name in br.get("affected_servers", []):
            srv_id = f"srv:{srv_name}"
            if srv_id not in self.seen_nodes:
                self.seen_nodes.add(srv_id)
                self.unique_servers.add(srv_name)
                self.nodes.append(
                    {
                        "id": srv_id,
                        "type": "attackFlowNode",
                        "position": {"x": _X_SERVER, "y": self.y_server},
                        "data": {
                            "nodeType": "server",
                            "label": srv_name,
                        },
                    }
                )
                self.y_server += _Y_SPACING

            # Package → Server edge
            edge_ps = f"e:{pkg_id}->{srv_id}"
            if edge_ps not in self.seen_nodes:
                self.seen_nodes.add(edge_ps)
                self.edges.append(
                    {
                        "id": edge_ps,
                        "source": pkg_id,
                        "target": srv_id,
                        "type": "smoothstep",
                        "style": {"stroke": "#3b82f6"},
                    }
                )

    def _add_agents(self, br: dict) -> None:
        # Agent self.nodes
        for agent_nm in br.get("affected_agents", []):
            agent_id = f"agent:{agent_nm}"
            if agent_id not in self.seen_nodes:
                self.seen_nodes.add(agent_id)
                self.unique_agents.add(agent_nm)
                agent_meta = self.agent_lookup.get(agent_nm, {})
                self.nodes.append(
                    {
                        "id": agent_id,
                        "type": "attackFlowNode",
                        "position": {"x": _X_AGENT, "y": self.y_agent},
                        "data": {
                            "nodeType": "agent",
                            "label": agent_nm,
                            "agent_type": agent_meta.get("agent_type", ""),
                            "status": agent_meta.get("status", ""),
                        },
                    }
                )
                self.y_agent += _Y_SPACING

            # Server → Agent self.edges (connect each affected server to this agent)
            for srv_name in br.get("affected_servers", []):
                srv_id = f"srv:{srv_name}"
                edge_sa = f"e:{srv_id}->{agent_id}"
                if edge_sa not in self.seen_nodes:
                    self.seen_nodes.add(edge_sa)
                    self.edges.append(
                        {
                            "id": edge_sa,
                            "source": srv_id,
                            "target": agent_id,
                            "type": "smoothstep",
                            "style": {"stroke": "#10b981"},
                        }
                    )

    def _add_credentials(self, br: dict) -> None:
        # Credential self.nodes
        for cred_name in br.get("exposed_credentials", []):
            cred_id = f"cred:{cred_name}"
            if cred_id not in self.seen_nodes:
                self.seen_nodes.add(cred_id)
                self.unique_credentials.add(cred_name)
                self.nodes.append(
                    {
                        "id": cred_id,
                        "type": "attackFlowNode",
                        "position": {"x": _X_CREDENTIAL, "y": self.y_credential + _Y_BRANCH_OFFSET},
                        "data": {
                            "nodeType": "credential",
                            "label": cred_name,
                        },
                    }
                )
                self.y_credential += _Y_SPACING

            # Server → Credential self.edges
            for srv_name in br.get("affected_servers", []):
                srv_id = f"srv:{srv_name}"
                edge_sc = f"e:{srv_id}->{cred_id}"
                if edge_sc not in self.seen_nodes:
                    self.seen_nodes.add(edge_sc)
                    self.edges.append(
                        {
                            "id": edge_sc,
                            "source": srv_id,
                            "target": cred_id,
                            "type": "smoothstep",
                            "animated": True,
                            "style": {"stroke": "#eab308"},
                        }
                    )

    def _add_tools(self, br: dict) -> None:
        # Tool self.nodes
        for tool_name in br.get("exposed_tools", br.get("reachable_tools", [])):
            tool_id = f"tool:{tool_name}"
            if tool_id not in self.seen_nodes:
                self.seen_nodes.add(tool_id)
                self.unique_tools.add(tool_name)
                self.nodes.append(
                    {
                        "id": tool_id,
                        "type": "attackFlowNode",
                        "position": {"x": _X_TOOL, "y": self.y_tool + _Y_BRANCH_OFFSET * 2},
                        "data": {
                            "nodeType": "tool",
                            "label": tool_name,
                        },
                    }
                )
                self.y_tool += int(_Y_SPACING * 0.8)

            # Server → Tool self.edges
            for srv_name in br.get("affected_servers", []):
                srv_id = f"srv:{srv_name}"
                edge_st = f"e:{srv_id}->{tool_id}"
                if edge_st not in self.seen_nodes:
                    self.seen_nodes.add(edge_st)
                    self.edges.append(
                        {
                            "id": edge_st,
                            "source": srv_id,
                            "target": tool_id,
                            "type": "smoothstep",
                            "style": {"stroke": "#a855f7"},
                        }
                    )

    def result(self, lm_stats: dict) -> dict:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "stats": {
                "total_cves": len(self.unique_cves),
                "total_packages": len(self.unique_packages),
                "total_servers": len(self.unique_servers),
                "total_agents": len(self.unique_agents),
                "total_credentials": len(self.unique_credentials),
                "total_tools": len(self.unique_tools),
                "severity_counts": self.severity_counts,
                "lateral_edges": lm_stats.get("lateral_edges", 0),
                "cross_poison_servers": lm_stats.get("cross_poison_servers", 0),
            },
        }
