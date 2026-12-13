import { describe, expect, it } from "vitest";

import { attackPathEvidenceGraph, buildAttackPathGraphModel } from "@/lib/attack-path-graph-model";
import { formatInventoryAgentLabel } from "@/lib/agent-topology-graph";
import { branchingFixture, demoFixture, edge, fanOutFixture, node, path } from "./fixtures/attack-path-graph-fixture";

describe("attack path graph model", () => {
  it("retains an explicit terminal finding hop and folds only off-path findings", () => {
    const { graph, selected } = branchingFixture();
    const model = buildAttackPathGraphModel(graph, selected);
    const ids = model.nodes.map(item => item.id);
    expect(ids).toContain("cve:next");
    expect(ids).not.toContain("cve:next-2");
    const pkg = model.nodes.find(item => item.id === "pkg:next")!;
    expect(pkg.role).toBe("path");
    expect(model.nodes.find(item => item.id === "cve:next")!.role).toBe("target");
    // The explicit terminal finding remains a hop, rather than becoming a badge.
    expect(pkg.findings.map(finding => finding.id)).toEqual(["cve:next-2"]);
    expect(pkg.findings[0]!.severity).toBe("medium");
    expect(model.nodes.find(item => item.id === "user:contractor")!.role).toBe("entry");
    expect(model.pathNodeIds).toEqual(["user:contractor", "sa:jit", "role:admin", "agent:copilot", "server:github", "pkg:next", "cve:next"]);
  });

  it("keeps loaded off-path findings separate from authoritative badge counts", () => {
    const { graph, selected } = branchingFixture();
    const model = buildAttackPathGraphModel(graph, selected);
    for (const item of model.nodes) {
      const recorded = new Set(graph.edges.flatMap(link => {
        const other = link.source === item.id ? link.target : link.target === item.id ? link.source : null;
        const otherNode = graph.nodes.find(candidate => candidate.id === other);
        return otherNode?.entity_type === "vulnerability" && !selected.hops.includes(otherNode.id) ? [otherNode.id] : [];
      }));
      expect(item.findings).toHaveLength(item.kind === "group" ? item.findings.length : recorded.size);
    }
    expect(model.nodes.find(item => item.id === "pkg:urllib3")!.findings).toHaveLength(1);
    expect(model.nodes.every(item => item.aggregate === undefined)).toBe(true);
  });

  it("branches off a shared node only along recorded edges to other paths in the snapshot", () => {
    const { graph, selected } = branchingFixture();
    const model = buildAttackPathGraphModel(graph, selected);
    const branch = model.nodes.filter(item => item.role === "branch").map(item => item.id).sort();
    expect(branch).toEqual(["agent:sre", "dataset:finance", "pkg:urllib3", "server:filesystem"]);
    expect(model.nodes.map(item => item.id)).not.toContain("agent:unrelated");
    const graphEdgeIds = new Set(graph.edges.map(link => link.id));
    for (const link of model.edges) expect(graphEdgeIds.has(link.id)).toBe(true);
    expect(model.edges.find(link => link.source === "agent:copilot" && link.target === "server:filesystem")?.onPath).toBe(false);
    expect(model.connectedPathCount).toBe(2);
  });

  it("never draws a connected path's hop that no recorded edge reaches", () => {
    const { graph, selected } = branchingFixture();
    // A stored hop list can name a node whose relationship was never recorded.
    const orphaned = { ...graph, edges: graph.edges.filter(link => link.id !== "server:filesystem->dataset:finance:accessed") };
    const model = buildAttackPathGraphModel(orphaned, selected);
    expect(model.nodes.map(item => item.id)).not.toContain("dataset:finance");
    const drawn = new Set(model.nodes.map(item => item.id));
    for (const item of model.nodes.filter(node => node.role === "branch")) {
      expect(model.edges.some(link => (link.source === item.id && drawn.has(link.target)) || (link.target === item.id && drawn.has(link.source)))).toBe(true);
    }
  });

  it("shows agents by the same display name as the rest of the product", () => {
    const { graph, selected } = demoFixture("headline");
    const model = buildAttackPathGraphModel(graph, selected);
    expect(model.nodes.find(item => item.id === "agent:copilot")!.label).toBe(formatInventoryAgentLabel("developer-copilot"));
    expect(model.nodes.find(item => item.id === "server:github")!.label).toBe("github-enterprise MCP");
  });

  it("names each asset by its recorded subtype", () => {
    const graph = {
      scan_id: "s", tenant_id: "t", created_at: "", interaction_risks: [], stats: {},
      nodes: [node("a", "agent", "a"), node("st", "data_store", "audit-evidence", { cloud_provider: "snowflake", resource_type: "stage" })],
      edges: [edge("a", "st", "accessed")], attack_paths: [],
    } as never;
    const model = buildAttackPathGraphModel(graph, path(["a", "st"], ["accessed"]));
    expect(model.nodes.find(item => item.id === "st")!.typeLabel).toBe("Stage");
  });

  it("draws recorded at-risk hops past the path, but only where a recorded edge reaches them", () => {
    const { graph, selected } = branchingFixture();
    const isolated = { ...graph, attack_paths: [selected] };
    const context = {
      nodes: [node("cred:openai", "credential", "OPENAI_API_KEY"), node("cred:floating", "credential", "UNLINKED")],
      edges: [edge("server:github", "cred:openai", "exposes_cred")],
    };
    const model = buildAttackPathGraphModel(isolated, selected, { context });
    const ids = model.nodes.map(item => item.id);
    expect(ids).toContain("cred:openai");
    expect(ids).not.toContain("cred:floating");
    expect(model.nodes.find(item => item.id === "cred:openai")!.role).toBe("branch");
    expect(model.edges.some(link => link.id === "server:github->cred:openai:exposes_cred")).toBe(true);
  });

  it("draws no branches when no other path touches the selected one", () => {
    const { graph, selected } = branchingFixture();
    const isolated = { ...graph, attack_paths: [selected] };
    const model = buildAttackPathGraphModel(isolated, selected);
    expect(model.nodes.every(item => item.role !== "branch")).toBe(true);
    expect(model.connectedPathCount).toBe(0);
  });

  it("collapses more than three same-type siblings into one count node and expands on request", () => {
    const { graph, selected } = fanOutFixture(5);
    const collapsed = buildAttackPathGraphModel(graph, selected);
    const group = collapsed.nodes.find(item => item.kind === "group")!;
    expect(group).toMatchObject({ count: 5, parentId: "server:s" });
    expect(group.label).toBe("5 cloud resources");
    expect(collapsed.nodes.filter(item => item.id.startsWith("endpoint:"))).toHaveLength(0);
    expect(collapsed.edges.some(link => link.source === "server:s" && link.target === group.id)).toBe(true);

    const expanded = buildAttackPathGraphModel(graph, selected, { expandedGroups: new Set([group.id]) });
    expect(expanded.nodes.filter(item => item.id.startsWith("endpoint:"))).toHaveLength(5);
    expect(expanded.nodes.some(item => item.kind === "group")).toBe(false);
  });

  it("folds each repeated sibling type when one card fans out to more than three branches", () => {
    const { graph, selected } = fanOutFixture(3);
    for (let index = 0; index < 3; index += 1) {
      graph.nodes.push(node(`cred:${index}`, "credential", `TOKEN_${index}`));
      graph.edges.push(edge("server:s", `cred:${index}`, "exposes_cred", "static_scan"));
      graph.attack_paths!.push(path(["agent:a", "server:s", `cred:${index}`], ["uses", "exposes_cred"], 5));
    }
    const model = buildAttackPathGraphModel(graph, selected);
    const groups = model.nodes.filter(item => item.kind === "group");
    expect(groups.map(group => [group.count, group.parentId]).sort()).toEqual([[3, "server:s"], [3, "server:s"]]);
    expect(model.nodes.filter(item => /^(endpoint|cred):/.test(item.id))).toHaveLength(0);
    const expanded = buildAttackPathGraphModel(graph, selected, { expandedGroups: new Set([groups[0]!.id]) });
    expect(expanded.nodes.filter(item => item.kind === "group")).toHaveLength(1);
  });

  it("folds each card's leaves into one group when per-type folding still leaves a tall column", () => {
    const { graph, selected } = fanOutFixture(0);
    graph.nodes.push(node("server:b", "server", "browser-helper"));
    graph.edges.push(edge("agent:a", "server:b", "uses"));
    graph.attack_paths!.push(path(["agent:a", "server:b"], ["uses"], 5));
    const leaf = (owner: string, id: string, type: string, relationship: string) => {
      graph.nodes.push(node(id, type, id));
      graph.edges.push(edge(owner, id, relationship, "static_scan"));
      graph.attack_paths!.push(path(["agent:a", owner, id], ["uses", relationship], 5));
    };
    leaf("server:s", "cred:1", "credential", "exposes_cred"); leaf("server:s", "cred:2", "credential", "exposes_cred"); leaf("server:s", "pkg:flask", "package", "depends_on");
    leaf("server:b", "cred:3", "credential", "exposes_cred"); leaf("server:b", "pkg:axios", "package", "depends_on"); leaf("server:b", "pkg:lodash", "package", "depends_on");
    const model = buildAttackPathGraphModel(graph, selected);
    const groups = model.nodes.filter(item => item.kind === "group").map(group => [group.parentId, group.count, group.label]).sort();
    expect(groups).toEqual([["server:b", 3, "3 related assets"], ["server:s", 3, "3 related assets"]]);
    expect(model.nodes.map(item => item.id)).toContain("server:b");
    const opened = buildAttackPathGraphModel(graph, selected, { expandedGroups: new Set(["group:server:b:related"]) });
    expect(opened.nodes.map(item => item.id)).toEqual(expect.arrayContaining(["cred:3", "pkg:axios", "pkg:lodash"]));
  });

  it("keeps three siblings visible", () => {
    const { graph, selected } = fanOutFixture(3);
    const model = buildAttackPathGraphModel(graph, selected);
    expect(model.nodes.filter(item => item.id.startsWith("endpoint:"))).toHaveLength(3);
    expect(model.nodes.some(item => item.kind === "group")).toBe(false);
  });

  it("derives context markers only from recorded attributes", () => {
    const { graph, selected } = branchingFixture();
    graph.nodes.find(node => node.id === "role:admin")!.attributes.admin_equivalent = true;
    graph.nodes.find(node => node.id === "dataset:finance")!.attributes.data_classification = "restricted";
    const model = buildAttackPathGraphModel(graph, selected);
    const markers = (id: string) => model.nodes.find(item => item.id === id)!.markers.map(marker => marker.kind);
    expect(markers("server:github")).toEqual(["internet"]);
    expect(markers("role:admin")).toEqual(["privileged"]);
    expect(markers("dataset:finance")).toEqual(["sensitive"]);
    // "unknown" is not proof of exposure.
    expect(markers("server:filesystem")).toEqual([]);
    expect(markers("user:contractor")).toEqual([]);
    expect(model.nodes.some(item => /internet/i.test(item.label))).toBe(false);
  });

  it("treats a 'none' sensitivity verdict and an explicit false exposure as no marker", () => {
    const graph = {
      scan_id: "s", tenant_id: "t", created_at: "", interaction_risks: [], stats: {},
      nodes: [node("a", "agent", "a", { internet_exposed: "false" }), node("d", "dataset", "d", { data_sensitivity: "none", privilege_level: "read" })],
      edges: [edge("a", "d", "accessed")],
      attack_paths: [],
    } as never;
    const selected = path(["a", "d"], ["accessed"]);
    const model = buildAttackPathGraphModel(graph, selected);
    expect(model.nodes.flatMap(item => item.markers)).toEqual([]);
  });

  it("classifies line style from the edge's own evidence envelope", () => {
    const { graph, selected } = branchingFixture();
    const model = buildAttackPathGraphModel(graph, selected);
    const evidence = (source: string, target: string) => model.edges.find(link => link.source === source && link.target === target)!.evidence;
    expect(evidence("user:contractor", "sa:jit")).toBe("recorded");
    expect(evidence("role:admin", "agent:copilot")).toBe("inferred");
    expect(evidence("server:github", "pkg:next")).toBe("unrecorded");
    expect(model.edges.find(link => link.source === "user:contractor")!.relationshipLabel).toMatch(/acted as/i);
  });

  it("keeps a finding that sits mid-path as a node so the chain is not broken", () => {
    const graph = {
      scan_id: "s", tenant_id: "t", created_at: "", interaction_risks: [], stats: {},
      nodes: [node("a", "agent", "a"), node("m", "misconfiguration", "open-bucket", {}, "high"), node("d", "dataset", "d")],
      edges: [edge("a", "m", "has_finding"), edge("m", "d", "exposes")],
      attack_paths: [],
    } as never;
    const model = buildAttackPathGraphModel(graph, path(["a", "m", "d"], ["has_finding", "exposes"]));
    expect(model.pathNodeIds).toEqual(["a", "m", "d"]);
  });
});

describe("attack path evidence graph", () => {
  it("holds every drawable node and its findings, and only recorded edges between them", () => {
    const { graph, selected } = fanOutFixture(5);
    const evidence = attackPathEvidenceGraph(graph, selected);
    const ids = evidence.nodes.map(item => item.id);
    expect(ids).toEqual(expect.arrayContaining(["agent:a", "server:s", "pkg:p", "cve:p", "endpoint:0", "endpoint:4"]));
    for (const link of evidence.edges) expect(graph.edges).toContainEqual(link);
    expect(evidence.attack_paths).toEqual([selected]);
  });
});

it("keeps the first recorded workload as entry when an Internet exposure marker precedes it", () => {
  const { graph } = branchingFixture();
  const selected = path(["server:github", "pkg:next", "cve:next"], ["depends_on", "vulnerable_to"]);
  const model = buildAttackPathGraphModel(graph, selected);
  expect(model.nodes.filter(node => node.role === "entry").map(node => node.id)).toEqual(["server:github"]);
  expect(model.nodes.filter(node => node.role === "target").map(node => node.id)).toEqual(["cve:next"]);
  expect(model.nodes.find(node => node.displayOnly)?.label).toBe("Internet");
});
