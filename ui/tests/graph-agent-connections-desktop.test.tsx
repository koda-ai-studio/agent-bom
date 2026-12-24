import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { GraphAgentConnections } from "@/components/graph-agent-connections";
import { api } from "@/lib/api";
import { useGraphNodeAggregates } from "@/lib/graph-node-aggregates";
import { scopeEvidenceGraph } from "@/lib/graph-scope-evidence";
import { buildGraph } from "../scripts/product-proof-graph.mjs";
import fixture from "./fixtures/product-proof-rollup.json";

vi.mock("@/lib/api", () => ({ api: { queryGraph: vi.fn(), getGraph: vi.fn() } }));
vi.mock("@/lib/graph-node-aggregates", () => ({ useGraphNodeAggregates: vi.fn() }));
vi.mock("@/hooks/use-narrow-viewport", () => ({ useNarrowViewport: () => false }));
vi.mock("@/lib/static-demo", () => ({ isStaticDemo: () => false }));

async function view(loss?: "depth_limit" | "edge_limit" | "traversal_budget", sample = false) {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const graph = buildGraph() as unknown as Awaited<ReturnType<typeof api.queryGraph>>;
  const rootId = "agent:developer-copilot";
  if (sample) {
    const root = graph.nodes.find(node => node.id === rootId)!;
    root.attributes = { ...root.attributes, source: "bundled-first-run-sample" };
  }
  vi.mocked(api.queryGraph).mockResolvedValue(loss ? {
    ...graph, truncated: loss === "traversal_budget",
    completeness: { status: loss === "edge_limit" ? "complete" : "truncated", complete: loss === "edge_limit",
      sampled: false, returned: graph.nodes.length, truncated: loss !== "edge_limit", edges_truncated: loss === "edge_limit", reason: loss },
  } : graph);
  vi.mocked(useGraphNodeAggregates).mockReturnValue(new Map());
  render(<GraphAgentConnections scanId={graph.scan_id} rootId={rootId} aggregate={fixture.node_aggregates[rootId].aggregate}
    scopeTotals="9 contained nodes · 3 direct children · 2 open issues" onInspect={vi.fn()} onFindings={vi.fn()} onUnavailable={vi.fn()} />);
  return { graph, toolbar: await screen.findByRole("toolbar", { name: "Agent connections view" }) };
}

it("keeps counts, entry route and view controls in one toolbar row above the canvas", async () => {
  const { toolbar } = await view();
  expect(toolbar).not.toHaveTextContent("partial neighborhood");
  expect(toolbar).toHaveTextContent(/Showing \d+ assets · \d+ recorded connections/);
  expect(within(toolbar).getByRole("tablist", { name: "Entry route" })).toBeInTheDocument();
  expect(within(toolbar).getByRole("radio", { name: "Graph" })).toBeChecked();
  expect(within(toolbar).getByRole("button", { name: "Details" })).toHaveAttribute("aria-expanded", "false");
});

it("moves scope totals, exposure context and the legend into a side panel that opens on demand", async () => {
  const { toolbar } = await view();
  expect(screen.queryByText("Exposure and tool context")).toBeNull();
  expect(screen.queryByText(/Amber: exposure route/)).toBeNull();
  expect(screen.queryByText("Scope totals")).toBeNull();
  fireEvent.click(within(toolbar).getByRole("button", { name: "Details" }));
  const panel = screen.getByRole("complementary", { name: "Connection details" });
  expect(panel).toHaveTextContent("9 contained nodes · 3 direct children · 2 open issues");
  expect(within(panel).getByRole("button", { name: "Internet-exposed: copilot-portal:2.4.0" })).toBeVisible();
  expect(panel).toHaveTextContent(/Amber: exposure route/);
  fireEvent.click(within(panel).getByRole("button", { name: "Close details" }));
  expect(screen.queryByRole("complementary", { name: "Connection details" })).toBeNull();
});

it("switches the canvas for a table of every recorded relationship in the scope, drawn or not", async () => {
  const { graph, toolbar } = await view();
  fireEvent.click(within(toolbar).getByRole("radio", { name: "Table" }));
  const table = screen.getByRole("table", { name: "Recorded relationships" });
  const scoped = scopeEvidenceGraph(graph as never, "agent:developer-copilot", true);
  expect(within(table).getAllByRole("row")).toHaveLength(scoped.edges.length + 1);
  expect(table).toHaveTextContent("prod-ai-admin");
  expect(screen.queryByText(/Relationship evidence \(/)).toBeNull();
  fireEvent.click(within(toolbar).getByRole("radio", { name: "Graph" }));
  expect(screen.queryByRole("table", { name: "Recorded relationships" })).toBeNull();
});

it("says so when the scope records no exposure or tool context, instead of an empty section", async () => {
  const graph = buildGraph() as unknown as Awaited<ReturnType<typeof api.queryGraph>>;
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const plain = { ...graph, nodes: graph.nodes.filter(node => !["policy", "container"].includes(node.entity_type) && node.id !== "agent:sre-runbook").map(node => ({ ...node, attributes: { ...node.attributes, internet_exposed: false } })) };
  plain.edges = graph.edges.filter(edge => plain.nodes.some(node => node.id === edge.source) && plain.nodes.some(node => node.id === edge.target));
  vi.mocked(api.queryGraph).mockResolvedValue(plain as never);
  vi.mocked(useGraphNodeAggregates).mockReturnValue(new Map());
  render(<GraphAgentConnections scanId={graph.scan_id} rootId="agent:developer-copilot" aggregate={fixture.node_aggregates["agent:developer-copilot"].aggregate}
    onInspect={vi.fn()} onFindings={vi.fn()} onUnavailable={vi.fn()} />);
  fireEvent.click(within(await screen.findByRole("toolbar", { name: "Agent connections view" })).getByRole("button", { name: "Details" }));
  expect(screen.getByRole("complementary", { name: "Connection details" })).toHaveTextContent("No shared MCP server, Internet exposure or tool control recorded for this scope.");
});

it.each(["depth_limit", "edge_limit", "traversal_budget"] as const)("marks a neighborhood partial on %s", async loss => {
  const { toolbar } = await view(loss);
  expect(toolbar).toHaveTextContent("partial neighborhood");
});

it("identifies the sample's coverage boundary and provides a local project command", async () => {
  await view(undefined, true);
  const banner = screen.getByRole("region", { name: "Sample workspace" });
  expect(banner).toHaveTextContent("Offline quickstart skips package vulnerability checks");
  fireEvent.click(within(banner).getByText("Scan your project"));
  expect(banner).toHaveTextContent("agent-bom quickstart --project . --run --open");
  expect(banner).toHaveTextContent("advisory services");
});

it("leaves customer scopes free of sample instructions", async () => {
  await view();
  expect(screen.queryByRole("region", { name: "Sample workspace" })).not.toBeInTheDocument();
});
