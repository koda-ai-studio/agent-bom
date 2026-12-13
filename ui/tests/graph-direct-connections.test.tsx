import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { GraphAgentConnections } from "@/components/graph-agent-connections";
import { api } from "@/lib/api";
import { node, edge } from "./fixtures/attack-path-graph-fixture";
import fixture from "./fixtures/product-proof-rollup.json";

vi.mock("@/lib/api", () => ({ api: { queryGraph: vi.fn(), getGraphIncidentEdges: vi.fn() } }));
vi.mock("@/lib/graph-node-aggregates", () => ({ useGraphNodeAggregates: () => new Map() }));
vi.mock("@/hooks/use-narrow-viewport", () => ({ useNarrowViewport: () => true }));
vi.mock("@/lib/static-demo", () => ({ isStaticDemo: () => false }));
vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({session: {tenant_id: "test"}}) }));

const root = node("agent:developer-copilot", "agent", "Copilot");
const neighbors = Array.from({length: 265}, (_, i) => node("server:" + i, "server", "Service " + i));
const generation = "a".repeat(32);
const read = vi.mocked(api.getGraphIncidentEdges);

async function open(count: number) {
  const nodes = neighbors.slice(0, count);
  vi.mocked(api.queryGraph).mockResolvedValue({scan_id: "scan", snapshot_generation: generation,
    attack_paths: [], interaction_risks: [], nodes: [root, ...nodes], edges: nodes.map(item => edge(root.id, item.id, "uses")), truncated: count > 60} as never);
  read.mockReset();
  read.mockImplementation(async (_, options) => {
    const start = Number(options.cursor ?? 0);
    const slice = neighbors.slice(start, start + 24);
    const more = start + 24 < neighbors.length;
    return {scan_id: "scan", snapshot_generation: generation, node_id: root.id, node: root, found: true, limit: 24,
      direction: options.direction, nodes: slice, edges: slice.map(item => edge(root.id, item.id, "uses")),
      next_cursor: more ? String(start + 24) : null, completeness: {complete: !more, missing_endpoint_count: 0}} as never;
  });
  const inspect = vi.fn();
  render(<GraphAgentConnections scanId="scan" rootId={root.id} generation={generation} onInspect={inspect}
    aggregate={fixture.node_aggregates["agent:developer-copilot"].aggregate} onFindings={vi.fn()} onUnavailable={vi.fn()} />);
  const browse = await screen.findByRole("button", {name: "Browse direct connections"});
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(browse);
  await screen.findByText("Service 0");
  return inspect;
}

it("reaches a twelfth page from a seven-neighbor preview without accumulating earlier rows", async () => {
  const inspect = await open(8);
  for (let i = 1; i <= 11; i++) {
    fireEvent.click(screen.getByRole("button", {name: "Next"}));
    await screen.findByText("Service " + i * 24);
    expect(screen.queryByText("Service 0")).toBeNull();
  }
  expect(read).toHaveBeenLastCalledWith(root.id, expect.objectContaining({snapshotGeneration: generation, cursor: "264"}));
  expect(screen.getByRole("button", {name: "Next"})).toBeDisabled();
  fireEvent.click(screen.getByText("Service 264"));
  expect(inspect).toHaveBeenCalledWith("server:264", "Service 264");
  fireEvent.click(screen.getByRole("button", {name: "Previous"}));
  await screen.findByText("Service 240");
});

it("rejects replaced snapshot rows instead of combining evidence", async () => {
  await open(63);
  const data = await read.mock.results[0]!.value;
  read.mockResolvedValueOnce({...data, snapshot_generation: "b".repeat(32)});
  fireEvent.click(screen.getByRole("button", {name: "Next"}));
  expect(await screen.findByRole("alert")).toHaveTextContent(/snapshot changed/i);
  expect(screen.queryByText("Service 0")).toBeNull();
});

it("resets the cursor on direction changes and excludes grants configured by peers", async () => {
  await open(63);
  const data = await read.mock.results[0]!.value;
  fireEvent.click(screen.getByRole("button", {name: "Next"}));
  await screen.findByText("Service 24");
  read.mockResolvedValueOnce({...data, direction: "out", edges: [
    {...edge(root.id, "credential:peer", "exposes_cred"), evidence: {configured_by: ["agent:peer"]}},
    edge(root.id, "server:missing", "uses"),
  ]});
  fireEvent.change(screen.getByRole("combobox"), {target: {value: "out"}});
  await screen.findByText("server:missing");
  expect(screen.queryByText("credential:peer")).toBeNull();
  expect(screen.getByRole("status")).toHaveTextContent("Partial evidence");
  expect(read.mock.calls.at(-1)![1].cursor).toBeUndefined();
});
