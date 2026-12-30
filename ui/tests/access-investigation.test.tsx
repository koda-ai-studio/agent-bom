import { describe, expect, it } from "vitest";
import { accessPaths } from "@/lib/access-investigation";
import { resolveSecurityGraphSurface } from "@/lib/security-graph-route";
import type { GraphQueryResponse } from "@/lib/api";

const snapshotTime = Date.parse("2026-10-19T02:00:00Z");

function result() {
  const link = (source: string, target: string, relationship: string) => ({
    id: source + target, source, target, relationship, traversable: true, direction: "directed",
    source_scan_id: "s", evidence: { tier: "recorded", freshness: "fresh" },
  });
  return {
    scan_id: "s", tenant_id: "t", snapshot_generation: "g",
    nodes: ["role", "peer", "person", "bucket"].map(id => ({ id, label: "shared", status: "active" })),
    edges: [link("person","role","assumes"),link("person","peer","assumes"),
      link("role","bucket","can_access"),link("peer","bucket","can_access"),
      link("bucket","person","assumes"),link("person","bucket","accessed")],
  } as unknown as GraphQueryResponse;
}

describe("access investigation", () => {
  it("has a distinct dashboard destination", () => {
    expect(resolveSecurityGraphSurface(new URLSearchParams("lens=access"))).toBe("access");
  });
  it("preserves two distinct routes and source direction with identical labels", () => {
    for (const reverse of [true,false]) {
      const { paths } = accessPaths(result(), reverse ? "bucket" : "person", reverse, "Access", snapshotTime);
      expect(paths.filter(p => p.length === 2).map(p => p.map(e=>e.id))).toEqual([
        ["personpeer","peerbucket"],["personrole","rolebucket"],
      ]);
      expect(paths.every(p => p.length <= 2 && p.every(e => e.relationship !== "accessed"))).toBe(true);
    }
  });
  it.each([
    { direction: "bidirectional" }, { traversable: false }, { source_scan_id: "other" },
    { valid_to: "2020-01-01T00:00:00Z" }, { valid_from: "invalid" },
    { evidence: { freshness: "fresh", authorization_decisions: [{decision: "implicit_deny"}] } },
    { evidence: { freshness: "fresh", runtime_outcome: "failed" } },
    { evidence: { freshness: "fresh", runtime_observed_state: "blocked" } },
    { evidence: { freshness: "fresh", runtime_receipts: [{ decision: "explicit_deny" }] } },
    { evidence: { freshness: "fresh", runtime_receipts: [{ count: 3, failure_count: 3 }] } },
    { activity_id: 3 }, { evidence: { freshness: "stale" } }, { evidence: { freshness: "fresh", blocked: true } },
    { evidence: { freshness: "fresh", decision: "explicit_deny" } }, { relationship: "trusts" },
  ])("omits ambiguous, stale and blocked edges %j", patch => {
    const data = result();
    Object.assign(data.edges[2]!, patch);
    expect(accessPaths(data, "bucket", true, "Access", snapshotTime).paths.flat().some(e=>e.id==="rolebucket")).toBe(false);
  });
  it("uses the retained snapshot time and an exclusive expiry", () => {
    const data = result();
    Object.assign(data.edges[2]!, {valid_from:"2026-10-19T02:00:00Z",valid_to:"2026-10-19T02:00:01Z"});
    const seen = (time: number) => accessPaths(data, "bucket", true, "Access", time).paths.flat().some(e => e.id === "rolebucket");
    expect(seen(snapshotTime - 1)).toBe(false);
    expect(seen(snapshotTime)).toBe(true);
    expect(seen(snapshotTime + 1000)).toBe(false);
    expect(seen(Number.NaN)).toBe(false);
  });
  it("keeps configuration separate and drops missing or inactive endpoints", () => {
    const data = result();
    data.edges[2]!.relationship = "uses";
    expect(accessPaths(data,"bucket",true,"Configuration", snapshotTime).paths.map(p => p[0]?.id)).toEqual(["rolebucket"]);
    Object.assign(data.nodes[0]!, {status:"inactive"});
    expect(accessPaths(data,"bucket",true,"Configuration", snapshotTime).paths).toEqual([]);
  });
});

it("accepts only generation-bound contributing scans in current inventory", () => {
  const generation = "a".repeat(32);
  const graph = { ...result(), scan_id: "current-estate:" + generation, snapshot_generation: generation,
    projection_source_scan_ids: ["s"] };
  const paths = () => accessPaths(graph, "bucket", true, "Access", snapshotTime).paths;
  expect(paths()).toHaveLength(4);
  graph.edges[2]!.source_scan_id = "unrelated";
  expect(paths()).toHaveLength(2);
  graph.snapshot_generation = "mismatch";
  expect(paths()).toHaveLength(0);
  graph.scan_id = "other-scan";
  expect(paths()).toHaveLength(0);
});

it("does not join edges across source scans or through ambiguous IDs", () => {
  const graph = result();
  const generation = "b".repeat(32);
  Object.assign(graph,{scan_id:"current-estate:"+generation, snapshot_generation:generation, projection_source_scan_ids:["s","t"]});
  graph.edges[0]!.source_scan_id = "t";
  expect(accessPaths(graph, "bucket", true, "Access", snapshotTime).crossScan).toBe(true);
  const paths = () => accessPaths(graph, "bucket", true, "Access", snapshotTime).paths;
  expect(paths().filter(p => p.length === 2)).toHaveLength(1);
  graph.nodes.push({...graph.nodes[1]!,label:"other account"});
  expect(paths().flat().some(e=>e.source==="peer")).toBe(false);
  graph.edges.push({...graph.edges[2]!, source:"person"});
  expect(paths()).toHaveLength(0);
});

it("does not turn failed-only receipts without a total into a grant", () => {
  const graph = result();
  Object.assign(graph.edges[2]!.evidence!, {runtime_receipts:[{success_count:0,failure_count:3}]});
  expect(accessPaths(graph,"bucket",true,"Access",snapshotTime).paths.flat().some(e=>e.source==="role")).toBe(false);
});

it("keeps recorded role bindings one hop and out of effective access", () => {
  const graph=result();
  graph.edges=graph.edges.slice(0,3).map(e=>({...e,relationship:"role_binding",traversable:false,evidence:{
    tier:"recorded",freshness:"fresh",source:"cloud-role-binding",
    grant_receipts:[{provider:"azure",role_id:"reader",scope:"/subscriptions/a",binding_id:"one",conditional:true}],
  }})) as typeof graph.edges;
  expect(accessPaths(graph,"person",false,"Access",snapshotTime).paths).toHaveLength(0);
  expect(accessPaths(graph,"person",false,"Bindings",snapshotTime).paths.map(p=>p.length)).toEqual([1,1]);
  expect(accessPaths(graph,"bucket",true,"Bindings",snapshotTime).paths[0]?.[0]?.source).toBe("role");
  graph.edges[0]!.traversable=true;
  graph.edges[1]!.source_scan_id="elsewhere";
  expect(accessPaths(graph,"person",false,"Bindings",snapshotTime).paths).toHaveLength(0);
});

it("separates account placement and old privilege guesses from permission paths in both directions", () => {
  const graph = result();
  const membership = graph.edges[2]!;
  membership.relationship = "member_of";
  Object.assign(graph.nodes[3]!, {entity_type:"account"});
  Object.assign(graph.edges[3]!.evidence!, { source:"cloud-inventory", basis:"write_privilege" });
  graph.edges = [membership, graph.edges[3]!];
  for (const [root, reverse] of [["bucket", true], ["role", false], ["peer", false]] as const) {
    expect(accessPaths(graph, root, reverse, "Access", snapshotTime).paths).toHaveLength(0);
  }
  expect(accessPaths(graph, "bucket", true, "Configuration", snapshotTime).paths).toEqual([[membership]]);
  Object.assign(graph.nodes[3]!, {entity_type:"group"});
  expect(accessPaths(graph, "role", false, "Access", snapshotTime).paths).toEqual([[membership]]);
});

it("does not treat failed runtime outcome fields as proof of access", () => {
  const graph = result();
  Object.assign(graph.edges[2]!.evidence!, {runtime_receipts:[{outcome:"denied", action:"read"}]});
  expect(accessPaths(graph,"role",false,"Access",snapshotTime).paths).toHaveLength(0);
});

it.each([false, true])("keeps every direct link before expanding a crowded branch (reverse=%s)", reverse => {
  const data = result();
  const edges: [string,string][] = [["root","a"],["root","z"]];
  for (let i=0;i<16;i++) {
    edges.push(["a","mid"+i]);
    for (let j=0;j<10;j++) edges.push(["mid"+i,"leaf"+j]);
  }
  data.nodes = Array.from(new Set(edges.flat()), id => ({...data.nodes[0]!,id}));
  data.edges = edges.map(([from,to]) => ({
    ...data.edges[0]!, id:from+"-"+to, source:reverse?to:from, target:reverse?from:to,
  }));
  // Multiple distinct grants to the same account produce many paths within the 192-link query budget.
  data.edges.push({...data.edges[0]!,id:"root-a-alternative"});
  const trace = accessPaths(data,"root",reverse,"Access",snapshotTime);
  expect(trace.limited).toBe(true);
  expect(trace.paths).toHaveLength(256);
  expect(trace.paths.filter(p=>p.length===1).map(p=>p[0]!.id)).toEqual(["root-a","root-a-alternative","root-z"]);
  expect(trace.paths.filter(p=>p.length===2)).toHaveLength(32);
});

it.each([{invalid:[" "]}, {invalid:[null]}, {invalid:"not-a-list"}])("rejects malformed binding evidence %j", ({invalid}) => {
  const data = result();
  const edge = data.edges[2]!;
  Object.assign(edge.evidence!, {authorization_decisions:[{action:"storage.get",binding_ids:invalid}]});
  expect(accessPaths(data,"bucket",true,"Access",snapshotTime).paths.flat()).not.toContain(edge);
});

describe("configuration paths through a shared server", () => {
  const pathGraph = (owners: unknown) => {
    const factory = result();
    const link = (source: string, target: string, relationship: string) => ({
      ...factory.edges[0]!, source, target, relationship, id: source + target,
      evidence: { ...factory.edges[0]!.evidence, ...(relationship === "exposes_cred" ? { configured_by: owners } : {}) },
    });
    return { ...factory,
      nodes: ["owner", "peer", "shared", "slot"].map(id => ({
        ...factory.nodes[0]!, id, entity_type: id === "shared" ? "server" : id === "slot" ? "credential" : "agent",
      })),
      edges: [link("owner","shared","uses"), link("peer","shared","uses"), link("shared","slot","exposes_cred")],
    };
  };
  it("attributes the reference only to its configuring agent in both directions", () => {
    const graph = pathGraph(["owner"]);
    const find = (id: string, reverse = false) => accessPaths(graph,id,reverse,"Configuration",snapshotTime).paths;
    expect(find("peer")).toEqual([[graph.edges[1]]]);
    expect(find("owner")[0]).toEqual([graph.edges[0],graph.edges[2]]);
    expect(find("slot",true)).toEqual([[graph.edges[0],graph.edges[2]], [graph.edges[2]]]);
    expect(find("shared")).toEqual([[graph.edges[2]]]);
  });
  it("retains two explicit contributors and rejects a malformed ownership list", () => {
    const inbound = (owners: unknown) => accessPaths(pathGraph(owners),"slot",true,"Configuration",snapshotTime)
      .paths.filter(path => path.length === 2).map(path => path[0]!.source);
    expect(inbound(["peer", "owner"])).toEqual(["owner", "peer"]);
    expect(inbound("owner")).toEqual([]);
    expect(inbound(["owner", null])).toEqual([]);
    expect(inbound([])).toEqual([]);
    expect(inbound(undefined)).toEqual([]);
    expect(accessPaths(pathGraph([]),"slot",true,"Configuration",snapshotTime).unassignedReference).toBe(true);
  });
});
