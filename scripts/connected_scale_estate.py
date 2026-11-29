"""Deterministic connected estate for traversal qualification.

Unlike the storage fixtures (independent nodes, no fan-out), every node here
hangs off one organization through the edges a real estate records:

    org -contains-> account -contains-> environment -contains-> cluster -contains-> workload
    workload -runs-> image
        image -depends_on-> package -vulnerable_to-> CVE
    account -owns-> agent -uses-> server -depends_on-> package
                                      server -provides_tool-> tool
                                      server -exposes_cred-> credential

Packages are shared across accounts, with a small hot set (think a TLS or
HTTP library) that most images ship, so impact and drill-down walks meet the
high in-degree hubs a real estate has. Node shares per ``nodes``: workloads
20%, images 4%, packages 30%, CVEs 10%, agents 4%, servers 8%, tools 16%,
credentials 8%.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from agent_bom.graph import UnifiedEdge, UnifiedGraph, UnifiedNode
from agent_bom.graph.edge_evidence import edge_evidence
from agent_bom.graph.types import EntityType, RelationshipType

SEVERITIES = ("critical", "high", "medium", "low")
HOT_PACKAGES = 200
PACKAGES_PER_IMAGE = 8
PACKAGES_PER_SERVER = 3
VULNERABLE_PACKAGE_RATE = 0.2
CLUSTERS_PER_ACCOUNT = 4


@dataclass(frozen=True)
class EstateShape:
    accounts: int
    workloads: int
    images: int
    packages: int
    cves: int
    agents: int
    servers: int
    tools: int
    credentials: int

    @classmethod
    def for_nodes(cls, nodes: int) -> EstateShape:
        if nodes < 1_000:
            raise ValueError("a connected estate needs at least 1,000 nodes")
        return cls(
            accounts=max(2, nodes // 10_000),
            workloads=int(nodes * 0.20),
            images=int(nodes * 0.04),
            packages=max(HOT_PACKAGES * 2, int(nodes * 0.30)),
            cves=int(nodes * 0.10),
            agents=int(nodes * 0.04),
            servers=int(nodes * 0.08),
            tools=int(nodes * 0.16),
            credentials=int(nodes * 0.08),
        )


@dataclass
class EstateLandmarks:
    """Node ids the traversal workload walks from; chosen, not searched for."""

    org: str = "org:0"
    accounts: list[str] = field(default_factory=list)
    hot_package: str = ""
    vulnerable_hot_package: str = ""
    hub_cve: str = ""
    agent: str = ""
    workload: str = ""
    image: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "org": self.org,
            "account": self.accounts[len(self.accounts) // 2] if self.accounts else "",
            "hot_package": self.hot_package,
            "vulnerable_hot_package": self.vulnerable_hot_package,
            "hub_cve": self.hub_cve,
            "agent": self.agent,
            "workload": self.workload,
            "image": self.image,
        }


def _package_for(rng: random.Random, packages: int) -> int:
    # 40% of draws land in the hot set; the rest spread over the long tail.
    return rng.randrange(HOT_PACKAGES) if rng.random() < 0.4 else rng.randrange(packages)


def build_connected_estate(
    nodes: int, *, seed: int = 2026, scan_id: str = "connected-scale", tenant_id: str = "default"
) -> tuple[UnifiedGraph, EstateLandmarks]:
    shape = EstateShape.for_nodes(nodes)
    rng = random.Random(seed)
    graph = UnifiedGraph(scan_id=scan_id, tenant_id=tenant_id, created_at="")
    marks = EstateLandmarks()
    add_node, add_edge = graph.add_node, graph.add_edge
    evidence = edge_evidence("connected_scale_fixture", "static_scan")

    def node(node_id: str, kind: EntityType, label: str, **kwargs: Any) -> None:
        add_node(UnifiedNode(id=node_id, entity_type=kind, label=label, data_sources=["connected_scale_fixture"], **kwargs))

    def edge(source: str, target: str, rel: RelationshipType) -> None:
        add_edge(UnifiedEdge(source=source, target=target, relationship=rel, evidence=dict(evidence)))

    node(marks.org, EntityType.ORG, "qualification-org")
    for a in range(shape.accounts):
        account = f"account:{a:05}"
        marks.accounts.append(account)
        node(account, EntityType.ACCOUNT, f"account-{a:05}", attributes={"provider": "aws"})
        edge(marks.org, account, RelationshipType.CONTAINS)
        environment = f"environment:{a:05}:prod"
        node(environment, EntityType.ENVIRONMENT, f"prod-{a:05}")
        edge(account, environment, RelationshipType.CONTAINS)
        for c in range(CLUSTERS_PER_ACCOUNT):
            cluster = f"cluster:{a:05}:{c}"
            node(cluster, EntityType.CLUSTER, f"eks-{a:05}-{c}")
            edge(environment, cluster, RelationshipType.CONTAINS)

    cve_ids = [f"vuln:CVE-2026-{c:06}" for c in range(shape.cves)]
    for c, cve in enumerate(cve_ids):
        severity = SEVERITIES[c % 4]
        node(
            cve,
            EntityType.VULNERABILITY,
            cve.removeprefix("vuln:"),
            severity=severity,
            risk_score=float(9 - c % 9),
            attributes={"vulnerability_id": cve.removeprefix("vuln:"), "cvss_score": float(9.8 - c % 7)},
        )

    package_ids = [f"pkg:pypi/lib-{p:07}@1.{p % 9}.0" for p in range(shape.packages)]
    for p, package in enumerate(package_ids):
        node(package, EntityType.PACKAGE, package.removeprefix("pkg:pypi/"), attributes={"ecosystem": "pypi"})
        if rng.random() < VULNERABLE_PACKAGE_RATE or p < HOT_PACKAGES // 10:
            for _ in range(1 + rng.randrange(3)):
                # Hot packages share a small CVE set so one advisory reaches a large estate.
                cve = cve_ids[rng.randrange(min(50, shape.cves))] if p < HOT_PACKAGES else cve_ids[rng.randrange(shape.cves)]
                edge(package, cve, RelationshipType.VULNERABLE_TO)
                if p == 0:
                    marks.vulnerable_hot_package, marks.hub_cve = package, cve
    marks.hot_package = package_ids[1]

    image_ids = [f"container:image:{i:07}" for i in range(shape.images)]
    for i, image in enumerate(image_ids):
        node(image, EntityType.CONTAINER, f"registry.example/app-{i:07}:1", attributes={"container_kind": "image"})
        for package in {package_ids[_package_for(rng, shape.packages)] for _ in range(PACKAGES_PER_IMAGE)}:
            edge(image, package, RelationshipType.DEPENDS_ON)
    marks.image = image_ids[0]

    for w in range(shape.workloads):
        workload = f"container:workload:{w:07}"
        cluster = f"cluster:{w % shape.accounts:05}:{(w // shape.accounts) % CLUSTERS_PER_ACCOUNT}"
        node(
            workload, EntityType.CONTAINER, f"deploy/app-{w:07}", attributes={"container_kind": "workload", "internet_exposed": w % 25 == 0}
        )
        edge(cluster, workload, RelationshipType.CONTAINS)
        edge(workload, image_ids[rng.randrange(shape.images)], RelationshipType.RUNS)
        if not marks.workload:
            marks.workload = workload

    for s in range(shape.servers):
        server = f"server:{s:07}"
        node(server, EntityType.SERVER, f"mcp-server-{s:07}")
        for package in {package_ids[_package_for(rng, shape.packages)] for _ in range(PACKAGES_PER_SERVER)}:
            edge(server, package, RelationshipType.DEPENDS_ON)
        for t in range(2):
            tool = f"tool:{s:07}:{t}"
            if s * 2 + t < shape.tools:
                node(tool, EntityType.TOOL, f"tool-{s:07}-{t}", attributes={"capability": "execute" if t == 0 and s % 10 == 0 else "read"})
                edge(server, tool, RelationshipType.PROVIDES_TOOL)
        if s < shape.credentials:
            credential = f"credential:{s:07}"
            node(credential, EntityType.CREDENTIAL, f"API_TOKEN_{s:07}")
            edge(server, credential, RelationshipType.EXPOSES_CRED)

    for g in range(shape.agents):
        agent = f"agent:{g:07}"
        node(agent, EntityType.AGENT, f"agent-{g:07}")
        edge(marks.accounts[g % shape.accounts], agent, RelationshipType.OWNS)
        for k in range(2):
            edge(agent, f"server:{(g * 2 + k) % shape.servers:07}", RelationshipType.USES)
        if not marks.agent:
            marks.agent = agent
    return graph, marks
