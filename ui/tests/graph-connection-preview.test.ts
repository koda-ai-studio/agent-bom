import { investigationFlow } from "@/lib/graph-investigation-flow";
import { nodeGlyph } from "@/lib/graph-container-kind";
import projections from "../e2e/fixtures/k8s-projection.json";
import { describe, expect, it } from "vitest";
import { initialPreview, graphConnectionPreview } from "@/lib/graph-connection-preview";
import { buildUnifiedFlowGraph } from "@/lib/unified-graph-flow";
import { createExpandedGraphFilters } from "@/components/lineage-filter";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import topology from "../e2e/fixtures/terraform-real-topology.json";

const flow = buildUnifiedFlowGraph({ ...topology, attack_paths: [], interaction_risks: [] } as unknown as UnifiedGraphData, createExpandedGraphFilters());
describe("connected graph preview", () => {
  it("bounds the real Terraform topology without inventing or reversing evidence", () => {
    const before = JSON.stringify(flow);
    const result = graphConnectionPreview(flow.nodes, flow.edges)!;
    expect(result.nodes).toHaveLength(6);
    expect(result.totalNodes).toBe(flow.nodes.length);
    expect(result.totalEdges).toBe(flow.edges.length);
    expect(result.roots).toHaveLength(flow.nodes.length);
    const connected = new Set([result.root.id]);
    for (let pass = 0; pass < 6; pass++) for (const edge of result.edges) {
      expect(flow.edges).toContain(edge);
      if (connected.has(edge.source) || connected.has(edge.target)) { connected.add(edge.source); connected.add(edge.target); }
    }
    expect(result.nodes.every(node => connected.has(node.id))).toBe(true);
    expect(JSON.stringify(flow)).toBe(before);
    const shuffled = graphConnectionPreview([...flow.nodes].reverse(), [...flow.edges].reverse())!;
    expect(shuffled.nodes.map(n => n.id).sort()).toEqual(result.nodes.map(n => n.id).sort());
  });
  it("can start from every node, including an isolated component", () => {
    for (const node of flow.nodes) expect(graphConnectionPreview(flow.nodes, flow.edges, node.id, 3)!.nodes).toContain(node);
    const isolated = { ...flow.nodes[0]!, id: "isolated" };
    const result = graphConnectionPreview([...flow.nodes, isolated], flow.edges, isolated.id)!;
    expect(result.nodes).toEqual([isolated]);
    expect(result.edges).toEqual([]);
  });
  it("handles empty and invalid roots without fabricating nodes", () => {
    expect(graphConnectionPreview([], [])).toBeNull();
    expect(graphConnectionPreview(flow.nodes, flow.edges, "missing", 3)!.nodes).toHaveLength(3);
  });
});


it("opens the recorded ingress, service and workload together and keeps the entire map available", () => {
  const { nodes, edges } = buildUnifiedFlowGraph({ ...projections.snapshot, attack_paths: [], interaction_risks: [] } as unknown as UnifiedGraphData, createExpandedGraphFilters());
  const preview = initialPreview(nodes, edges, undefined, false)!;
  expect(preview.root.data.label).toBe("ingress: prod/web");
  expect(preview.nodes.map(n => n.data.label)).toEqual(expect.arrayContaining([
    "service: prod/web", "pod: prod/web-7c9f-1", "app", "image: nginx:1.19.0",
  ]));
  const layout = investigationFlow(preview.nodes, preview.edges, "auto");
  const chain = ["ingress: prod/web", "service: prod/web", "pod: prod/web-7c9f-1", "app", "image: nginx:1.19.0"]
    .map(label => layout.nodes.find(n => n.data.label === label)!);
  expect(layout.primaryPath).toEqual([]);
  expect(new Set(chain.map(n => n.position.y)).size).toBe(1);
  expect(new Set(layout.nodes.map(n => nodeGlyph(n.data.nodeType, n.data.attributes, n.data.entityType))).size).toBe(6);
  const sides = layout.nodes.filter(n => !chain.includes(n)).map(n => n.position.y - chain[0]!.position.y);
  expect(Math.min(...sides)).toBeLessThan(0);
  expect(Math.max(...sides)).toBeGreaterThan(0);
  expect(preview.edges.every(edge => edges.includes(edge))).toBe(true);
  expect(preview.allNodes).toHaveLength(20);
  expect(preview.allEdges).toHaveLength(25);
  const again = initialPreview([...nodes].reverse(), [...edges].reverse(), undefined, false)!;
  expect(again.nodes.map(n => n.id).sort()).toEqual(preview.nodes.map(n => n.id).sort());
  expect(initialPreview(nodes, [], undefined, false)).toBeNull();
  expect(initialPreview(nodes, edges, undefined, true)).toBeNull();
  const pivot = nodes.find(n => n.data.label === "deployment: prod/web")!;
  expect(initialPreview(nodes, edges, pivot.id, false)?.root.id).toBe(pivot.id);
});
