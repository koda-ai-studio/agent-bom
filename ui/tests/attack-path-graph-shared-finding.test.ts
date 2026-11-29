import { describe, expect, it } from "vitest";

import { buildAttackPathGraphModel } from "@/lib/attack-path-graph-model";
import { PATH_DESKTOP_MIN_ZOOM, layoutAttackPathGraph } from "@/lib/attack-path-graph-layout";
import { attackPathViewport } from "@/lib/attack-path-graph-viewport";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import demo from "./fixtures/demo-cve-2023-4863-paths.json";
import identity from "./fixtures/demo-claims-triage-19-paths.json";

const graph = demo as unknown as UnifiedGraphData;
const pathFrom = (entry: string) => graph.attack_paths!.find(path => path.hops[0] === entry)!;

function entryId(label: string) {
  return graph.nodes.find(node => node.label === label)!.id;
}

describe("attack path card on the demo estate's CVE-2023-4863 paths", () => {
  const cases = ["Data Pipeline", "claims-triage-19", "provider-onboarding-16"].map(label => {
    const path = pathFrom(entryId(label));
    const model = buildAttackPathGraphModel(graph, path);
    return { label, path, model, layout: layoutAttackPathGraph(model, "LR") };
  });

  it.each(cases.map(item => [item.label, item] as const))("%s: another path that only reaches the same finding is counted, not drawn", (_, { path, model }) => {
    const finding = path.hops.at(-1)!;
    const reached = new Set(model.pathNodeIds.filter(id => id !== finding));
    const links = model.edges.filter(edge => edge.source !== finding && edge.target !== finding);
    for (let grew = true; grew;) {
      grew = false;
      for (const edge of links) for (const [a, b] of [[edge.source, edge.target], [edge.target, edge.source]] as const) {
        if (reached.has(a) && !reached.has(b)) { reached.add(b); grew = true; }
      }
    }
    expect(model.nodes.map(node => node.id).filter(id => id !== finding && !reached.has(id))).toEqual([]);
    expect(model.sameFindingPaths).toBeGreaterThan(0);
  });

  it.each(cases.map(item => [item.label, item] as const))("%s: branches sit below the selected path, never above it", (_, { model, layout }) => {
    const spineY = layout.positions.get(model.pathNodeIds[0]!)!.y;
    for (const node of model.nodes) expect(layout.positions.get(node.id)!.y, node.id).toBeGreaterThanOrEqual(spineY);
  });

  it.each(cases.map(item => [item.label, item] as const))("%s: every selected-path arrow points along the path", (_, { model }) => {
    const order = new Map(model.pathNodeIds.map((id, index) => [id, index]));
    for (const edge of model.edges.filter(item => item.onPath)) {
      expect(order.get(edge.source)!, edge.id).toBeLessThan(order.get(edge.target)!);
    }
  });

  it.each(cases.map(item => [item.label, item] as const))("%s: two drawn cards never read the same", (_, { model }) => {
    const seen = model.nodes.map(node => `${node.label}\u0000${node.typeLabel}`);
    expect(new Set(seen).size).toBe(seen.length);
  });

  it.each(cases.map(item => [item.label, item] as const))("%s: the whole card fits a laptop frame on the first view", (_, { model, layout }) => {
    const view = attackPathViewport(layout, model.pathNodeIds, { width: 1180, height: 640 }, PATH_DESKTOP_MIN_ZOOM);
    expect(view.hiddenNodeIds).toEqual([]);
  });

});

it("names the owner when two drawn cards would read the same", () => {
  const stamp = "2026-10-19T02:00:00+00:00";
  const node = (id: string, entity_type: string, label: string) => ({ id, entity_type, label, severity: "none", status: "active", risk_score: 0, attributes: {}, dimensions: {}, data_sources: ["fixture"], compliance_tags: [] });
  const edge = (source: string, target: string, relationship: string) => ({ id: `${relationship}:${source}:${target}`, source, target, relationship, direction: "directed", traversable: true, weight: 1, evidence: { tier: "static_scan" }, first_seen: stamp, last_seen: stamp });
  const twins = {
    scan_id: "s", tenant_id: "t", created_at: stamp, interaction_risks: [], stats: { total_nodes: 0, total_edges: 0, severity_counts: {} },
    nodes: [node("agent:a", "agent", "a"), node("server:s", "server", "s"), node("image:one", "container_image", "api:1"), node("image:two", "container_image", "worker:2"),
      node("pkg:one", "package", "pillow@9.0.0"), node("pkg:two", "package", "pillow@9.0.0"), node("vuln:x", "vulnerability", "CVE-X")],
    edges: [edge("agent:a", "server:s", "uses"), edge("server:s", "image:one", "runs"), edge("server:s", "image:two", "runs"), edge("image:one", "pkg:one", "contains"),
      edge("image:two", "pkg:two", "contains"), edge("pkg:one", "vuln:x", "vulnerable_to"), edge("pkg:two", "vuln:x", "vulnerable_to")],
    attack_paths: [
      { hops: ["agent:a", "server:s", "image:one", "pkg:one", "vuln:x"], edges: [], composite_risk: 9 },
      { hops: ["agent:a", "server:s", "image:two", "pkg:two", "vuln:x"], edges: [], composite_risk: 8 },
    ],
  } as unknown as UnifiedGraphData;
  const model = buildAttackPathGraphModel(twins, twins.attack_paths![0]!);
  const pillows = model.nodes.filter(card => card.label === "pillow@9.0.0");
  expect(pillows.map(card => card.typeLabel).sort()).toEqual(["Package · in api:1", "Package · in worker:2"]);
});

describe("attack path card for an agent -> role -> data path that shares its agent with CVE paths", () => {
  const ident = identity as unknown as UnifiedGraphData;
  const path = ident.attack_paths!.find(item => item.hops[0] === "agent:claims-triage-19" && item.hops.length === 3 && item.hops[2]!.includes("database"))!;
  const model = buildAttackPathGraphModel(ident, path);
  const layout = layoutAttackPathGraph(model, "LR");

  it("draws its branches below the path, every one inside the first frame", () => {
    const spineY = layout.positions.get(model.pathNodeIds[0]!)!.y;
    for (const node of model.nodes) expect(layout.positions.get(node.id)!.y, node.id).toBeGreaterThanOrEqual(spineY);
    const view = attackPathViewport(layout, model.pathNodeIds, { width: 1180, height: 640 }, PATH_DESKTOP_MIN_ZOOM);
    expect(view.hiddenNodeIds).toEqual([]);
  });

  it("never draws two cards that read the same", () => {
    const seen = model.nodes.map(node => `${node.label}\u0000${node.typeLabel}`);
    expect(new Set(seen).size).toBe(seen.length);
  });

  it("fans an expanded package group out right of its image, not down the image's side", () => {
    const group = model.nodes.find(node => node.kind === "group")!;
    const expanded = buildAttackPathGraphModel(ident, path, { expandedGroups: new Set([group.id]) });
    const open = layoutAttackPathGraph(expanded, "LR");
    const image = group.parentId!;
    const packages = expanded.nodes.filter(node => node.semanticOwner === image);
    expect(packages.length).toBeGreaterThan(1);
    for (const pkg of packages) expect(open.positions.get(pkg.id)!.x, pkg.label).toBeGreaterThan(open.positions.get(image)!.x);
  });

  it("reads every branch left to right in its own hop order", () => {
    const x = (id: string) => layout.positions.get(id)!.x;
    const backwards = model.edges.filter(edge => !edge.onPath && x(edge.target) < x(edge.source)).map(edge => `${edge.source} -> ${edge.target}`);
    expect(backwards).toEqual([]);
  });
});

it("on a phone, a branch server's packages follow the server, not the last hop", () => {
  const path = pathFrom(entryId("Data Pipeline"));
  const model = buildAttackPathGraphModel(demo as unknown as UnifiedGraphData, path);
  const phone = layoutAttackPathGraph(model, "TB");
  const server = model.nodes.find(node => node.label === "warehouse-server")!;
  const cve = phone.positions.get(path.hops.at(-1)!)!;
  for (const pkg of model.nodes.filter(node => node.role === "branch" && node.entityType === "package")) {
    expect(phone.positions.get(pkg.id)!.y, pkg.label).toBeGreaterThan(phone.positions.get(server.id)!.y);
    expect(phone.positions.get(pkg.id)!.y, pkg.label).toBeLessThan(cve.y);
  }
});
