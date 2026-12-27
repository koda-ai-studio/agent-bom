import { expect, it } from "vitest";
import { agentPathGraph } from "@/lib/graph-agent-path";
import { scopeEvidenceGraph } from "@/lib/graph-scope-evidence";
import { buildUnifiedFlowGraph } from "@/lib/unified-graph-flow";
import { createExpandedGraphFilters } from "@/components/lineage-filter";
import { buildGraph } from "../scripts/product-proof-graph.mjs";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import counts from "./fixtures/product-proof-rollup.json";

function sample() {
  const graph = scopeEvidenceGraph(buildGraph() as unknown as UnifiedGraphData, "agent:developer-copilot", true);
  const flow = buildUnifiedFlowGraph(graph, { layers: createExpandedGraphFilters().layers, severity: null, agentName: null, vulnOnly: false, maxDepth: 32 });
  flow.nodes = flow.nodes.map(node => ({ ...node, data: { ...node.data, findingAggregate: counts.node_aggregates[node.id as keyof typeof counts.node_aggregates]?.aggregate, onExploreFindings: () => {} } }));
  return { graph, flow };
}

it("ends one exposure story at the crown-jewel data an exposed credential opens, with findings above each owner", () => {
  const { graph, flow } = sample();
  const original = JSON.stringify(graph);
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  const pos = (id: string) => result.nodes.find(node => node.id === id)!.position;
  const path = ["display:internet", "container:copilot-portal", "agent:developer-copilot", "server:filesystem", "cred:aws", "store:ai-training"];
  for (let i = 1; i < path.length; i++) expect(pos(path[i]!).x).toBeGreaterThan(pos(path[i - 1]!).x);
  for (const id of path.slice(1)) expect(pos(id).y).toBe(pos("display:internet").y);
  expect(pos("tool:exec").x).toBe(pos("cred:aws").x);
  expect(pos("tool:exec").y).toBeGreaterThan(pos("cred:aws").y);
  expect(pos("server:github").y).toBe(pos("tool:exec").y);
  // The crown rests on the data store's recorded sensitivity, not on the credential.
  expect(result.nodes.find(node => node.id === "store:ai-training")!.data.attributes?.risk_context).toMatchObject({ crown_jewel: true });
  expect(result.nodes.find(node => node.id === "cred:aws")!.data.attributes?.risk_context).toBeUndefined();
  for (const edge of result.edges) expect(Math.abs(pos(edge.target).x - pos(edge.source).x)).toBeLessThanOrEqual(248);
  for (const owner of ["agent:developer-copilot", "server:filesystem"]) {
    const group = result.nodes.find(node => node.id === `display:scope-findings:${owner}`)!;
    expect(group.data.readingFindings?.count).toBe(1);
    expect(group.position.y).toBeLessThan(pos(owner).y);
    expect(group.position.x - pos(owner).x).toBeLessThanOrEqual((pos("server:filesystem").x - pos("agent:developer-copilot").x) / 2);
    expect(result.edges.find(edge => edge.target === group.id)).toMatchObject({source: owner, data: {exposurePath: false, traversable: false}});
  }
  for (const excluded of ["sa:jit-review", "role:prod-admin", "agent:sre-runbook"]) expect(result.nodes.some(node => node.id === excluded)).toBe(false);
  expect(result.nodes.find(node => node.id === "agent:developer-copilot")!.data.scopeAdmin?.label).toBe("prod-ai-admin");
  expect(result.nodes.find(node => node.id === "server:filesystem")!.data.scopePeers?.[0]?.label).toBe("SRE Runbook Agent");
  expect(result.edges.find(edge => edge.data?.originalRelationship === "hosted_on")).toMatchObject({ source: "container:copilot-portal", target: "agent:developer-copilot", data: { originalSource: "agent:developer-copilot", originalTarget: "container:copilot-portal", relationshipLabel: "Hosts" } });
  expect(result.edges.filter(edge => !edge.data?.displayOnly).every(edge => graph.edges.some(record => record.id === edge.id))).toBe(true);
  // One amber route to the data; the shell tool branches in the structure colour.
  const pairs = new Set(path.slice(1).map((id, index) => `${path[index]}>${id}`));
  for (const edge of result.edges) {
    expect(edge.style?.stroke === "var(--graph-edge-exposure)").toBe(pairs.has(`${edge.source}>${edge.target}`));
    if (edge.data?.exposurePath) expect(edge.style?.strokeDasharray).toBeUndefined();
    expect(edge.data?.quietLabel).toBe(true);
  }
  expect(JSON.stringify(graph)).toBe(original);
});

it("selects the identity entry separately while retaining principal access and modeled evidence", () => {
  const {graph, flow} = sample();
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {}, "identity");
  expect(result.nodes.some(node => ["display:internet", "container:copilot-portal"].includes(node.id))).toBe(false);
  const chain = ["sa:jit-review", "role:prod-admin", "agent:developer-copilot", "server:filesystem", "tool:exec"];
  for (let i = 1; i < chain.length; i++) expect(result.nodes.find(node => node.id === chain[i])!.position.x).toBeGreaterThan(result.nodes.find(node => node.id === chain[i - 1])!.position.x);
  expect(result.edges.find(edge => edge.data?.relationship === "can_access")).toMatchObject({source: "role:prod-admin", target: "agent:developer-copilot", style: {stroke: "var(--graph-edge-risk)", strokeDasharray: "6 3"}, data: {quietLabel: false}});
  expect(result.edges.some(edge => edge.data?.exposurePath)).toBe(false);
});

it("keeps recorded evidence solid, unknown findings absent, and unexposed graphs without Internet", () => {
  const { graph, flow } = sample();
  graph.nodes.forEach(node => { node.attributes.internet_exposed = false; });
  flow.nodes.forEach(node => { node.data.attributes = { ...node.data.attributes, internet_exposed: false }; node.data.findingAggregate = undefined; });
  graph.edges.forEach(edge => { edge.evidence = { tier: "static_scan" }; });
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  expect(result.nodes.some(node => node.id === "display:internet" || node.type === "findingGroupNode")).toBe(false);
  expect(result.edges.filter(edge => !edge.data?.displayOnly).every(edge => !edge.style?.strokeDasharray)).toBe(true);
  expect(result.edges.some(edge => edge.data?.exposurePath)).toBe(false);
});

it("never upgrades modeled impact links or invents a critical asset classification", () => {
  const {graph, flow} = sample();
  const record = graph.edges.find(edge => edge.source === "server:filesystem" && edge.target === "tool:exec")!;
  record.evidence = {tier: "modeled_infrastructure"};
  flow.nodes.find(node => node.id === "cred:aws")!.data.attributes = {};
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  expect(result.edges.find(edge => edge.id === record.id)).toMatchObject({style: {strokeDasharray: "6 3"}, data: {evidenceMode: "inferred"}});
  expect(result.nodes.find(node => node.id === "cred:aws")!.data.attributes).toEqual({});
});

it("keeps the capability endpoint when another server has more findings, without overlapping disclosure groups", () => {
  const {graph, flow} = sample();
  const github = flow.nodes.find(node => node.id === "server:github")!;
  github.data.findingAggregate = {...counts.node_aggregates["server:filesystem"].aggregate, issue_count: 2};
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  expect(result.edges.find(edge => edge.source === "server:filesystem" && edge.target === "cred:aws")?.data?.exposurePath).toBe(true);
  expect(result.edges.some(edge => edge.source === "server:filesystem" && edge.target === "tool:exec")).toBe(true);
  expect(new Set(result.nodes.map(node => `${node.position.x},${node.position.y}`)).size).toBe(result.nodes.length);
});

it("draws recorded exposure as part of the selected path without persisting a new edge", () => {
  const {graph, flow} = sample();
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  const context = result.edges.find(edge => edge.source === "display:internet")!;
  expect(context.data).toMatchObject({displayOnly: true, traversable: false, exposurePath: true});
  expect(context.markerEnd).toBeDefined();
  expect(context.style?.strokeDasharray).toBeUndefined();
});

it("names a scope's one disclosed finding instead of counting it", () => {
  const {graph, flow} = sample();
  const server = flow.nodes.find(node => node.id === "server:filesystem")!;
  server.data.soleFinding = {label: "CVE-2024-37891", severity: "medium"};
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  const group = result.nodes.find(node => node.id === "display:scope-findings:server:filesystem")!;
  expect(group.data.label).toBe("CVE-2024-37891");
  expect(group.data.readingFindings?.count).toBe(1);
  const counted = result.nodes.find(node => node.id === "display:scope-findings:agent:developer-copilot");
  if (counted) expect(counted.data.label).toMatch(/^Findings \(\d+\)$/);
});

it("hangs every finding group straight off its owner: above a path card, below a branch card", () => {
  const {graph, flow} = sample();
  for (const node of flow.nodes) if (!node.data.findingAggregate?.issue_count) node.data.findingAggregate = {issue_count: 2, by_severity: {high: 2}} as never;
  const result = agentPathGraph(graph, flow, "agent:developer-copilot", () => {});
  const byId = new Map(result.nodes.map(node => [node.id, node]));
  const pathY = byId.get("agent:developer-copilot")!.position.y;
  const groups = result.nodes.filter(node => node.type === "findingGroupNode");
  expect(groups.some(group => byId.get(String(group.data.displayTargetId))!.position.y > pathY)).toBe(true);
  for (const group of groups) {
    const owner = byId.get(String(group.data.displayTargetId))!;
    expect(group.position.x).toBe(owner.position.x);
    if (owner.position.y === pathY) expect(group.position.y).toBeLessThan(owner.position.y);
    else expect(group.position.y).toBeGreaterThan(owner.position.y);
    const link = result.edges.find(edge => edge.target === group.id)!;
    // The canvas draws only curves: aligned handles make the curve a straight vertical line.
    expect(link).toMatchObject({type: "smoothstep", data: {directOverview: true}});
    expect([link.sourceHandle, link.targetHandle]).toEqual(group.position.y < owner.position.y ? ["context-up", "from-below"] : ["context-down", "from-above"]);
  }
  const spots = result.nodes.map(node => `${node.position.x},${node.position.y}`);
  expect(new Set(spots).size).toBe(spots.length);
});

it("draws the reference lab as one tree: Internet, endpoint, host, agent, identity, data; the MCP server branches", async () => {
  const proof = JSON.parse((await import("node:fs")).readFileSync("../examples/reference-evidence-lab/generated/correlation-proof.json", "utf8"));
  const root = "agent:model:reference-workload";
  const table = proof.capture_fixture.rollup;
  const graph = scopeEvidenceGraph(proof.capture_fixture.graph as UnifiedGraphData, root, true);
  const flow = buildUnifiedFlowGraph(graph, { layers: createExpandedGraphFilters().layers, severity: null, agentName: null, vulnOnly: false, maxDepth: 32 });
  flow.nodes = flow.nodes.map(node => {
    const findings = table.scope_findings[node.id] ?? [];
    return { ...node, data: { ...node.data, findingAggregate: table.node_aggregates[node.id]?.aggregate, onExploreFindings: () => {},
      soleFinding: findings.length === 1 ? { issue_key: findings[0].issue_key, label: findings[0].label, severity: findings[0].severity } : undefined } };
  });
  const result = agentPathGraph(graph, flow, root, () => {});
  const pos = (id: string) => result.nodes.find(node => node.id === id)!.position;
  const path = ["display:internet", "service:reference-api", "container:iac:reference-api", root, "identity:model:reference-workload", "data-store:reference-customer-records"];
  for (let i = 1; i < path.length; i++) {
    expect(pos(path[i]!).x).toBeGreaterThan(pos(path[i - 1]!).x);
    expect(pos(path[i]!).y).toBe(pos(path[0]!).y);
  }
  const pairs = new Set(path.slice(1).map((id, index) => `${path[index]}>${id}`));
  for (const edge of result.edges) expect(edge.style?.stroke === "var(--graph-edge-exposure)").toBe(pairs.has(`${edge.source}>${edge.target}`));
  // The server branches below the path; its tool sits one column past it, reached once.
  expect(pos("server:mcp:document-review").y).toBeGreaterThan(pos(root).y);
  expect(pos("tool:runtime:render-untrusted-image").y).toBe(pos("server:mcp:document-review").y);
  expect(pos("tool:runtime:render-untrusted-image").x).toBeGreaterThan(pos("server:mcp:document-review").x);
  expect(result.edges.filter(edge => edge.target === "tool:runtime:render-untrusted-image").map(edge => edge.data?.relationship)).toEqual(["provides_tool"]);
  // One CVE occurrence is drawn once, on the exposed host.
  const groups = result.nodes.filter(node => node.type === "findingGroupNode");
  expect(groups.map(node => [node.data.displayTargetId, node.data.label])).toEqual([["container:iac:reference-api", "CVE-2023-4863"]]);
  expect(result.edges.filter(edge => !edge.data?.displayOnly).every(edge => graph.edges.some(record => record.id === edge.id))).toBe(true);
});

it("keeps both a server's direct tool link and its credential branch moving forward", () => {
  const { graph } = sample();
  const root = "agent:developer-copilot";
  const ids = new Set([root, "server:filesystem", "tool:exec", "cred:aws"]);
  graph.nodes = graph.nodes.filter(node => ids.has(node.id));
  graph.edges = graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) && edge.relationship !== "invoked");
  graph.edges.push({ ...graph.edges[0]!, id: "via", source: "cred:aws", target: "tool:exec", relationship: "reaches_tool" });
  const flow = buildUnifiedFlowGraph(graph, { layers: createExpandedGraphFilters().layers, severity: null, agentName: null, vulnOnly: false, maxDepth: 32 });
  for (const node of flow.nodes.filter(n => n.id === root || n.id === "server:filesystem")) {
    node.data.findingAggregate = counts.node_aggregates["server:filesystem"].aggregate;
    node.data.onExploreFindings = () => {};
  }
  // Read-only disclosure groups should not hide relationship verbs.
  graph.nodes.push({ ...graph.nodes[0]!, id: "agent:source" });
  const extra = { ...graph.edges[0]!, id: "entry", source: "agent:source", target: root, relationship: "platform_for" };
  graph.edges.push(extra);
  flow.nodes.push({ ...flow.nodes[0]!, id: extra.source });
  flow.edges.push({ ...extra, data: { relationship: extra.relationship } });
  const result = agentPathGraph(graph, flow, root, () => {});
  const via = result.edges.find(edge => edge.id === "via");
  expect(via).toMatchObject({ source: "cred:aws", target: "tool:exec", targetHandle: "scope-in-2", data: { outsideColumn: false } });
  const pos = (id: string) => result.nodes.find(node => node.id === id)!.position;
  expect(pos("server:filesystem").x).toBeLessThan(pos("cred:aws").x);
  expect(pos("cred:aws").x).toBeLessThan(pos("tool:exec").x);
  expect(pos("server:filesystem").y).toBe(pos("tool:exec").y);
  expect(pos("cred:aws").y).toBeGreaterThan(pos("tool:exec").y);
  expect(result.edges.find(edge => edge.data?.relationship === "provides_tool")).toMatchObject({ source: "server:filesystem", target: "tool:exec" });
  expect(result.edges.find(edge => edge.data?.relationship === "uses")?.data?.labelVisibility).toBe("show");
});

it("does not expand a server's credentials through an incoming link to the agent", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  const root = "agent:developer-copilot", server = "server:filesystem";
  graph.edges = graph.edges.filter(e => e.source === server);
  graph.edges.push({ ...graph.edges[0]!, source: server, target: root, id: "incoming", relationship: "can_access" });
  const view = scopeEvidenceGraph(graph, root, true);
  expect(view.edges.map(e => e.id)).toEqual(["incoming"]);
});

it("checks shared-server shortcuts without scanning every link for each pair", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  const root = "agent:developer-copilot", peer = "agent:sre-runbook";
  const shortcut = graph.edges.find(e => e.relationship === "shares_server")!;
  const usage = graph.edges.find(e => e.source === root && e.relationship === "uses")!;
  const ids = Array.from({ length: 6 }, (_, i) => "server:" + i);
  graph.nodes = [...graph.nodes.filter(n => [root, peer].includes(n.id)),
    ...ids.map(id => ({ ...graph.nodes[0]!, id, entity_type: "server" }))];
  const edges = [
    ...ids.map(target => ({ ...usage, target, id: "use:" + target })),
    ...Array.from({ length: 100 }, (_, i) => ({ ...shortcut, id: "pair:" + i })),
  ];
  let reads = 0;
  graph.edges = edges.map(edge => ({ ...edge, get source() { reads++; return edge.source; } }));
  const view = scopeEvidenceGraph(graph, root);
  expect(view.edges).toHaveLength(edges.length);
  expect(reads).toBeLessThan(edges.length * 20);
});

it.each([true, false])("keeps independent scopes with identical issue titles (keys available: %s)", (hasKeys) => {
  const { graph, flow } = sample();
  const owners = ["agent:developer-copilot", "server:filesystem"];
  for (const owner of owners) {
    const node = flow.nodes.find(node => node.id === owner)!;
    node.data.findingAggregate = counts.node_aggregates["server:filesystem"].aggregate;
    node.data.soleFinding = { issue_key: hasKeys ? owner : undefined, label: "Overly broad access", severity: "high" };
  }
  const view = agentPathGraph(graph, flow, owners[0]!, () => {});
  expect(view.nodes.filter(node => node.data.label === "Overly broad access").map(node => node.data.displayTargetId)).toEqual(owners);
});

it("places the sole recorded platform before the agent, with no implied Internet boundary", () => {
  const { graph } = sample();
  const root = "agent:developer-copilot";
  const server = "server:filesystem";
  const source = "provider:bundled-first-run-sample";
  graph.nodes = graph.nodes.filter(node => node.id === root || node.id === server);
  graph.nodes.push({ ...graph.nodes[0]!, entity_type: "provider", id: source, label: "bundled-first-run-sample", attributes: {} });
  graph.edges = graph.edges.filter(edge => edge.source === root && edge.target === server);
  graph.edges.push({ ...graph.edges[0]!, source, target: root, relationship: "platform_for", id: "platform" });
  const flow = buildUnifiedFlowGraph(graph, { layers: createExpandedGraphFilters().layers, severity: null, agentName: null, vulnOnly: false, maxDepth: 32 });
  const view = agentPathGraph(graph, flow, root, () => {});
  const position = (id: string) => view.nodes.find(node => node.id === id)!.position;
  expect(position(source).x).toBeLessThan(position(root).x);
  expect(position(source).y).toBe(position(root).y);
  expect(view.nodes.some(node => node.id === "display:internet")).toBe(false);
});
