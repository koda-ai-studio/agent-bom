import { describe, expect, it } from "vitest";
import { scopeEvidenceGraph } from "@/lib/graph-scope-evidence";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import { buildGraph } from "../scripts/product-proof-graph.mjs";

describe("recorded agent neighborhood", () => {
  it("shows the actual MCP intermediary and preserves inbound admin access", () => {
    const original = buildGraph() as unknown as UnifiedGraphData;
    const graph = scopeEvidenceGraph(original, "agent:developer-copilot");
    expect(graph.nodes.map(node => node.id)).toContain("server:filesystem");
    expect(graph.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: "sa:jit-review", target: "role:prod-admin", relationship: "assumes" }),
      expect.objectContaining({ source: "role:prod-admin", target: "agent:developer-copilot", relationship: "can_access" }),
      expect.objectContaining({ source: "agent:developer-copilot", target: "server:filesystem", relationship: "uses" }),
      expect.objectContaining({ source: "agent:sre-runbook", target: "server:filesystem", relationship: "uses" }),
    ]));
    expect(graph.edges.some(edge => edge.relationship === "shares_server")).toBe(false);
    expect(graph.edges.every(edge => original.edges.some(recorded => recorded.id === edge.id && recorded.source === edge.source && recorded.target === edge.target))).toBe(true);
  });
  it("retains a shared-server relationship when its intermediary is not recorded", () => {
    const original = buildGraph() as unknown as UnifiedGraphData;
    const shortcut = original.edges.find(edge => edge.relationship === "shares_server")!;
    expect(shortcut).toBeDefined();
    const withoutServer = { ...original, nodes: original.nodes.filter(node => node.id !== "server:filesystem"),
      edges: original.edges.filter(edge => edge.source !== "server:filesystem" && edge.target !== "server:filesystem") };
    const graph = scopeEvidenceGraph(withoutServer, "agent:developer-copilot");
    expect(graph.edges).toContainEqual(shortcut);
    expect(graph.nodes.some(node => node.id === "server:filesystem")).toBe(false);
  });

});

it("only follows credential references configured by the focused agent on a shared server", () => {
  const original = buildGraph() as unknown as UnifiedGraphData;
  const node = (id: string, entity_type: string) => ({ ...original.nodes[0], id, entity_type, label: id });
  const edge = (source: string, relationship: string, target: string, evidence = {}) =>
    ({ ...original.edges[0], id: [source, relationship, target].join(":"), source, relationship, target, evidence });
  const graph = { ...original, nodes: [node("owner", "agent"), node("peer", "agent"), node("shared", "server"),
    node("slot", "credential"), node("store", "data_store"), node("query", "tool")],
    edges: [edge("owner", "uses", "shared"), edge("peer", "uses", "shared"), edge("shared", "provides_tool", "query"),
      edge("shared", "exposes_cred", "slot", { configured_by: ["owner"] }), edge("slot", "can_access", "store")] } as UnifiedGraphData;
  const peer = scopeEvidenceGraph(graph, "peer", true);
  expect(peer.nodes.map(n => n.id)).toEqual(["owner", "peer", "shared", "query"]);
  expect(peer.edges).toEqual(graph.edges.slice(0, 3));
  expect(scopeEvidenceGraph(graph, "owner", true).edges).toEqual(graph.edges);
  const shared = { ...graph, edges: graph.edges.map(link => link.relationship === "exposes_cred"
    ? { ...link, evidence: { configured_by: ["owner", "peer"] } } : link) };
  expect(scopeEvidenceGraph(shared, "peer", true).edges).toEqual(shared.edges);
  expect(graph.edges[3]?.evidence).toEqual({ configured_by: ["owner"] });
});
