import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { credentialTrace } from "@/lib/graph-credential-trace";
import { GraphCredentialTrace } from "@/components/graph-credential-trace";
import { api, type GraphQueryResponse } from "@/lib/api";
import { RankedCredentialTrace } from "@/components/ranked-credential-trace";
import type { UnifiedEdge, UnifiedNode } from "@/lib/graph-schema";

function snapshot() {
  const receipt = { owner_node_id: "a", rule_id: "AGENT_REACHES_PRIVILEGED", finding_id: "f&1",
    runtime_reachability_verified: false };
  const node = (id: string, entity_type: string, label: string, attributes = {}) =>
    ({ id, entity_type, label, attributes, status: "active", severity: "high" } as UnifiedNode);
  const nodes = [
    node("a", "agent", "Editor"), node("b", "agent", "Editor"),
    node("s", "server", "Files"), node("t", "server", "Search"),
    node("u", "server", "Files"), node("tool", "tool", "read_file"),
    node("f", "misconfiguration", "Agent reaches credential", {
      ...receipt, assessment_basis: "graph_topology", credential_node_ids: ["x", "y", "missing"],
    }),
    ...["x", "y", "z"].map((id, i) => node(id, "credential", "untrusted value", {
      source_ids: { env_key: "APP_KEY", server_id: ["s", "t", "u"][i] },
    })),
  ];
  function edge(source: string, relationship: string, target: string) {
    return { id: [source, relationship, target].join("/"), source, target, relationship, direction: "directed",
      weight: 1, first_seen: "", last_seen: "", traversable: true, source_scan_id: "scan", evidence: relationship === "vulnerable_to"
        ? { ...receipt, tier: "derived" } : { tier: "static_scan" } } as UnifiedEdge;
  }
  const edges = [
    edge("a", "uses", "s"), edge("s", "exposes_cred", "x"), edge("x", "vulnerable_to", "f"),
    edge("a", "vulnerable_to", "f"), edge("s", "provides_tool", "tool"),
    edge("a", "uses", "t"), edge("t", "exposes_cred", "y"), edge("y", "vulnerable_to", "f"),
    edge("b", "uses", "u"), edge("u", "exposes_cred", "z"), edge("z", "vulnerable_to", "f"),
    edge("a", "uses", "u"), edge("s", "exposes_cred", "x"),
  ];
  return { nodes, edges, scan_id: "scan" };
}

it("joins distinct credential occurrences to the selected owner's finding and reports missing references", () => {
  const graph = snapshot();
  expect(credentialTrace(graph, "b")).toBeNull();
  const trace = credentialTrace(graph, "a")!;
  expect(trace.total).toBe(3);
  expect(trace.paths.map(p => [p.server.id, p.key, p.tools])).toEqual([["s", "APP_KEY", ["read_file"]], ["t", "APP_KEY", []]]);
});

it.each([0, 1, 2, 3])("requires directed evidence from this scan at hop %i", i => {
  for (const bad of [{ source_scan_id: "other" }, { direction: "bidirectional" }, { evidence: {} }, { traversable: false }, { source: "wrong" }]) {
    const graph = snapshot();
    graph.edges.pop();
    Object.assign(graph.edges[i]!, bad);
    expect(credentialTrace(graph, "a")?.paths.some(p => p.server.id === "s") ?? false).toBe(false);
  }
});

it("rejects mismatched assessments and unsafe key names", () => {
  const graph = snapshot();
  graph.edges[2]!.evidence!.finding_id = "other";
  graph.nodes.find(n => n.id === "y")!.attributes!.source_ids = { env_key: "value=hidden", server_id: "t" };
  expect(credentialTrace(graph, "a")).toBeNull();
});

it("switches the entire explanation by occurrence, links the finding and returns to connections", () => {
  const trace = credentialTrace(snapshot(), "a")!;
  const close = vi.fn();
  render(<GraphCredentialTrace trace={trace} partial onClose={close} scope="Project" />);
  expect(screen.getByText(/2 of 3/)).toBeVisible();
  expect(screen.getByText(/Partial neighborhood/)).toBeVisible();
  expect(screen.getByText(/read_file/)).toBeVisible();
  expect(screen.queryByText(/untrusted value/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "APP_KEY · Search" }));
  expect(screen.queryByText(/read_file/)).toBeNull();
  expect(screen.getByText(/Remove APP_KEY from Search/)).toBeVisible();
  expect(screen.getByText("Runtime use unverified")).toBeVisible();
  expect(screen.getByRole("link", { name: "Open finding" })).toHaveAttribute("href", "/findings?scan=scan&finding=f%261");
  fireEvent.click(screen.getByRole("button", { name: "Back to connections" }));
  expect(close).toHaveBeenCalledOnce();
});

it("does not present stale, foreign, ambiguous or resolved associations as an active exposure", () => {
  for (const field of [{ freshness: "stale" }, { configured_by: ["b"] }, { configured_by: "a" }]) {
    const graph = snapshot();
    graph.edges.pop();
    Object.assign(graph.edges[1]!.evidence!, field);
    expect(credentialTrace(graph, "a")?.paths.map(path => path.id)).toEqual(["y"]);
  }
  const graph = snapshot();
  const finding = graph.nodes.find(n => n.id === "f")!;
  expect(credentialTrace({ ...graph, nodes: [...graph.nodes, { ...finding, id: "f2" }] }, "a")).toBeNull();
  finding.status = "resolved";
  expect(credentialTrace(graph, "a")).toBeNull();
});

it("reserves server qualifiers for names that need disambiguation on compact screens", () => {
  const trace = credentialTrace(snapshot(), "a")!;
  trace.paths[1]!.key = "OTHER_KEY";
  render(<GraphCredentialTrace trace={trace} partial={false} onClose={vi.fn()} scope={null} />);
  expect(screen.getByRole("button", { name: "OTHER_KEY" })).toBeVisible();
});

it.each(["a", "s", "x", "tool"])("excludes inactive evidence for %s", id => {
  const graph = snapshot();
  graph.nodes.find(n => n.id === id)!.status = "resolved";
  const trace = credentialTrace(graph, "a");
  if (id === "tool") expect(trace?.paths[0]?.tools).toEqual([]);
  else expect(trace?.paths.map(p => p.id) ?? []).toEqual(id === "a" ? [] : ["y"]);
});

it("rejects a foreign use and deduplicates recorded server context", () => {
  const graph = snapshot();
  graph.edges.push(graph.edges[4]!);
  expect(credentialTrace(graph, "a")!.paths[0]!.tools).toEqual(["read_file"]);
  graph.edges[0]!.evidence!.configured_by = ["b"];
  expect(credentialTrace(graph, "a")!.paths.map(p => p.id)).toEqual(["y"]);
});

vi.mock("@/lib/api", () => ({ api: { queryGraph: vi.fn() }, severityColor: () => "", severityText: (value: string) => value }));

function ranked() {
  const graph = { ...snapshot(), tenant_id: "customer", snapshot_generation: "g1" };
  const path = { hops: ["a", "t", "y", "f"], edges: ["uses", "exposes_cred", "vulnerable_to"] };
  const view = <RankedCredentialTrace graph={graph} path={path} scanId="scan">Ranked canvas</RankedCredentialTrace>;
  return { graph, path, view };
}

it("reads only on demand, starts at the ranked occurrence and reuses its pinned evidence", async () => {
  const { graph, path, view } = ranked();
  vi.mocked(api.queryGraph).mockClear().mockResolvedValueOnce(graph as GraphQueryResponse);
  render(view);
  const trigger = screen.getByRole("button", { name: "Trace credential exposure" });
  expect(api.queryGraph).not.toHaveBeenCalled();
  fireEvent.click(trigger);
  expect(await screen.findByText(/Remove APP_KEY from Search/)).toBeVisible();
  expect(api.queryGraph).toHaveBeenCalledWith(expect.objectContaining({ roots: path.hops, snapshot_generation: "g1",
    scan_id: "scan", max_nodes: 64, max_edges: 128, include_attack_paths: false }), expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "APP_KEY · Files" }));
  expect(screen.getByText(/Remove APP_KEY from Files/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Back to ranked path" }));
  expect(screen.getByText("Ranked canvas")).toBeVisible();
  fireEvent.click(trigger);
  expect(screen.getByText(/Remove APP_KEY from Search/)).toBeVisible();
  expect(api.queryGraph).toHaveBeenCalledTimes(1);
});

it.each(["tenant", "scan", "generation", "server", "finding", "binding"])("keeps the graph on %s mismatch", async mismatch => {
  const { graph, path, view } = ranked();
  const changed = structuredClone(graph);
  if (mismatch === "tenant") changed.tenant_id = "another";
  if (mismatch === "scan") changed.scan_id = "another";
  if (mismatch === "generation") changed.snapshot_generation = "new";
  if (mismatch === "server") path.hops[1] = "s";
  if (mismatch === "finding") graph.nodes.find(n => n.id === "f")!.attributes!.finding_id = "other";
  if (mismatch === "binding") changed.edges.splice(6, 1);
  vi.mocked(api.queryGraph).mockResolvedValueOnce(changed as GraphQueryResponse);
  render(view);
  fireEvent.click(screen.getByRole("button", { name: "Trace credential exposure" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not verify");
  expect(screen.queryByText("Reduce the exposure")).toBeNull();
  expect(screen.getByText("Ranked canvas")).toBeVisible();
});

it("keeps a compact selector for larger sets without mixing same-name bindings", () => {
  const trace = credentialTrace(snapshot(), "a")!;
  const first = trace.paths[0]!;
  trace.paths = Array.from({ length: 30 }, (_, i) => ({
    ...first, id: String(i), server: { ...first.server, id: String(i) }, tools: ["read_" + i],
  }));
  trace.total = trace.paths.length;
  render(<GraphCredentialTrace trace={trace} partial={false} scope={null} onClose={vi.fn()} />);
  const picker = screen.getByRole("combobox", { name: "Credential reference" });
  expect(screen.getAllByRole("option")).toHaveLength(30);
  fireEvent.change(picker, { target: { value: "29" } });
  expect(screen.getByText(/read_29/)).toBeVisible();
  expect(screen.queryByText(/read_0/)).toBeNull();
});

it("does not carry a pending response into a new snapshot or offer a suppressed path", async () => {
  const { graph, view, path } = ranked();
  let finish!: (response: GraphQueryResponse) => void;
  const read = vi.mocked(api.queryGraph).mockClear().mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  const { rerender } = render(view);
  fireEvent.click(screen.getByRole("button", { name: "Trace credential exposure" }));
  rerender(<RankedCredentialTrace graph={{ ...graph, snapshot_generation: "g2" }} path={path} scanId="scan">New snapshot</RankedCredentialTrace>);
  expect(read.mock.calls[0]![1]!.signal!.aborted).toBe(true);
  finish(graph as GraphQueryResponse);
  expect(await screen.findByText("New snapshot")).toBeVisible();
  expect(screen.queryByText("Reduce the exposure")).toBeNull();
  rerender(<RankedCredentialTrace graph={graph} path={{ ...path, suppressed: true }} scanId="scan">Suppressed</RankedCredentialTrace>);
  expect(screen.queryByRole("button", { name: "Trace credential exposure" })).toBeNull();
});

it("traces the originating scan only when the current projection attests it", () => {
  const generation = "c".repeat(32);
  const graph = { ...snapshot(), scan_id: "current-estate:" + generation, snapshot_generation: generation,
    tenant_id: "t", projection_source_scan_ids: ["scan"] };
  expect(credentialTrace(graph, "a")?.paths).toHaveLength(2);
  expect(credentialTrace({ ...graph, projection_source_scan_ids: [] }, "a")).toBeNull();
  expect(credentialTrace({ ...graph, snapshot_generation: "wrong" }, "a")).toBeNull();
  graph.projection_source_scan_ids.push("another");
  graph.edges.pop(); // Drop the duplicate unmodified exposure before changing its source.
  graph.edges[1]!.source_scan_id = "another";
  expect(credentialTrace(graph, "a")?.paths.map(p => p.server.id)).toEqual(["t"]);
});
