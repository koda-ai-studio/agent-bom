import { afterEach, describe, expect, it, vi } from "vitest";

import { expandCompactAttackPathPage } from "@/lib/attack-path-page-compact";

const agent = { id: "agent:a", label: "A", role: "agent" };
const server = { id: "server:s", label: "S", role: "server" };
const store = (index: number) => ({ id: `data:${index}`, label: `store ${index}`, role: "data" });
const sharedReceipt = { source_node_id: "agent:a", target_node_id: "server:s", relationship: "uses", runtime_references: [] };
const exposureReceipt = { ...sharedReceipt, runtime_outcome: "unknown" };
const storeReceipt = (index: number) => ({ source_node_id: "server:s", target_node_id: `data:${index}`, relationship: "can_access" });
const ranking = { order: ["severity"], severity: "high" };
const dimensions = { reachability: { status: "complete" } };
const agentToServer = { id: "uses:agent:a:server:s", source: "agent:a", target: "server:s", relationship: "uses" };
const serverToStore = (index: number) => ({ id: `can_access:server:s:data:${index}`, source: "server:s", target: `data:${index}` });

function fullPath(index: number) {
  return {
    hops: ["agent:a", "server:s", `data:${index}`],
    edges: ["uses", "can_access"],
    summary: `A reaches store ${index}`,
    reachability_basis: ["graph_path"],
    finding_ids: [`f${index}`],
    composite_risk: 50 - index,
    hop_evidence: [sharedReceipt, storeReceipt(index)],
    ranking_factors: ranking,
    exposure_path: {
      id: `path-${index}`,
      label: `store ${index}`,
      source: agent,
      target: store(index),
      hops: [agent, server, store(index)],
      relationships: [agentToServer, serverToStore(index)],
      hopEvidence: index === 0 ? [exposureReceipt, storeReceipt(index)] : [{ relationship: "rewritten" }, storeReceipt(index)],
      nodeIds: ["agent:a", "server:s", `data:${index}`],
      edgeIds: ["uses:agent:a:server:s", `can_access:server:s:data:${index}`],
      evidenceDimensions: dimensions,
      summary: index === 0 ? "a summary that differs from the path record" : `A reaches store ${index}`,
      reachabilityBasis: ["graph_path"],
      findings: [`f${index}`],
    },
  };
}

// The page the API returns with view=compact for the same two paths (see path_page_compact.py).
const compactPage = {
  view: "compact",
  nodes: [],
  pagination: { offset: 0, limit: 2 },
  interned: {
    entities: [agent, store(0), server, store(1)],
    hop_evidence: [sharedReceipt, storeReceipt(0), storeReceipt(1), { relationship: "rewritten" }],
    relationships: [agentToServer, serverToStore(0), serverToStore(1)],
    objects: [ranking, { runtime_outcome: "unknown" }, {}, dimensions],
  },
  attack_paths: [
    {
      hops: ["agent:a", "server:s", "data:0"],
      edges: ["uses", "can_access"],
      summary: "A reaches store 0",
      reachability_basis: ["graph_path"],
      finding_ids: ["f0"],
      composite_risk: 50,
      hop_evidence_refs: [0, 1],
      exposure_path_compact: {
        id: "path-0",
        label: "store 0",
        sourceRef: 0,
        targetRef: 1,
        hopRefs: [0, 2, 1],
        relationshipRefs: [0, 1],
        hopEvidenceExtraRefs: [1, 2],
        summary: "a summary that differs from the path record",
        objectRefs: { evidenceDimensions: 3 },
        derived: ["nodeIds", "reachabilityBasis", "findings", "edgeIds"],
      },
      object_refs: { ranking_factors: 0 },
    },
    {
      hops: ["agent:a", "server:s", "data:1"],
      edges: ["uses", "can_access"],
      summary: "A reaches store 1",
      reachability_basis: ["graph_path"],
      finding_ids: ["f1"],
      composite_risk: 49,
      hop_evidence_refs: [0, 2],
      exposure_path_compact: {
        id: "path-1",
        label: "store 1",
        sourceRef: 0,
        targetRef: 3,
        hopRefs: [0, 2, 3],
        relationshipRefs: [0, 2],
        hopEvidenceRefs: [3, 2],
        objectRefs: { evidenceDimensions: 3 },
        derived: ["nodeIds", "summary", "reachabilityBasis", "findings", "edgeIds"],
      },
      object_refs: { ranking_factors: 0 },
    },
  ],
};

const fullPage = { nodes: [], pagination: { offset: 0, limit: 2 }, attack_paths: [fullPath(0), fullPath(1)] };

describe("expandCompactAttackPathPage", () => {
  it("rebuilds exactly the full page from a compact page", () => {
    expect(expandCompactAttackPathPage(structuredClone(compactPage))).toEqual(fullPage);
  });

  it("gives every path its own copies of shared records", () => {
    const expanded = expandCompactAttackPathPage(structuredClone(compactPage)) as unknown as typeof fullPage;
    const [first, second] = expanded.attack_paths;
    expect(first!.exposure_path.source).not.toBe(second!.exposure_path.source);
    expect(first!.hop_evidence[0]).not.toBe(second!.hop_evidence[0]);
  });

  it("returns a full page unchanged", () => {
    const page = structuredClone(fullPage);
    expect(expandCompactAttackPathPage(page)).toBe(page);
  });
});

describe("api.getGraphAttackPaths", () => {
  afterEach(() => {
    vi.resetModules();
    vi.doUnmock("@/lib/api-transport");
  });

  it("requests the compact view and hands callers the full page", async () => {
    const get = vi.fn().mockResolvedValue(structuredClone(compactPage));
    vi.doMock("@/lib/api-transport", async (importOriginal) => ({ ...(await importOriginal<object>()), get }));
    const { graphApi } = await import("@/lib/api-graph");
    const page = await graphApi.getGraphAttackPaths({ scanId: "scan-1", limit: 2 });
    expect(get.mock.calls[0]![0]).toBe("/v1/graph/attack-paths?scan_id=scan-1&limit=2&view=compact");
    expect(page).toEqual(fullPage);
  });

  it("requests the cross-vendor queue in the compact view too", async () => {
    const get = vi.fn().mockResolvedValue(structuredClone(compactPage));
    vi.doMock("@/lib/api-transport", async (importOriginal) => ({ ...(await importOriginal<object>()), get }));
    const { graphApi } = await import("@/lib/api-graph");
    const page = await graphApi.getGraphAttackPaths({ scanId: "scan-1", crossVendor: true });
    expect(get.mock.calls[0]![0]).toBe("/v1/graph/attack-paths/cross-vendor?scan_id=scan-1&view=compact");
    expect(page).toEqual(fullPage);
  });
});

describe("expandCompactAttackPathPage edges", () => {
  const evidence = { reason: "estate_uses_server", tier: "modeled_infrastructure" };
  const fullEdge = (source: string, target: string) => ({
    id: `uses:${source}:${target}`, source, target, source_id: source, target_id: target, relationship: "uses", evidence,
  });

  it("restores derived ids and interned evidence", () => {
    const page = {
      view: "compact",
      attack_paths: [],
      interned: { objects: [evidence], edge_derived: ["id", "source_id", "target_id"] },
      edges: [
        { source: "a", target: "b", relationship: "uses", object_refs: { evidence: 0 } },
        { source: "b", target: "c", relationship: "uses", object_refs: { evidence: 0 } },
      ],
    };
    expect(expandCompactAttackPathPage(page)).toEqual({ attack_paths: [], edges: [fullEdge("a", "b"), fullEdge("b", "c")] });
  });

  it("leaves edges alone when nothing was derived", () => {
    const edge = { id: "custom", source: "a", target: "b", relationship: "uses" };
    const page = { view: "compact", attack_paths: [], interned: { objects: [], edge_derived: [] }, edges: [{ ...edge, object_refs: {} }] };
    expect(expandCompactAttackPathPage(page)).toEqual({ attack_paths: [], edges: [edge] });
  });
});
