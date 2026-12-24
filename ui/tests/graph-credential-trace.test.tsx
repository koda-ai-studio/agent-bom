import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { credentialTrace } from "@/lib/graph-credential-trace";
import { GraphCredentialTrace } from "@/components/graph-credential-trace";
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
  const picker = screen.getByRole("combobox", { name: "Credential reference" });
  expect(screen.getAllByRole("option").map(option => option.textContent)).toEqual(["1. APP_KEY · Files", "2. APP_KEY · Search"]);
  fireEvent.change(picker, { target: { value: "y" } });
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
  expect(screen.getAllByRole("option").map(option => option.textContent)).toEqual(["1. APP_KEY", "2. OTHER_KEY"]);
});
