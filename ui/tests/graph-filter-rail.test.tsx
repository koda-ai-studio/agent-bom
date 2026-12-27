import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { GraphViewControls } from "@/components/graph-view-controls";
import { createExpandedGraphFilters, DEFAULT_FILTERS, FilterPanel } from "@/components/lineage-filter";
import type { FilterValidValues } from "@/lib/filter-algebra";

const valid = (layers: string[]) => ({
  layers: new Set(layers), severities: new Set(["", "critical", "high", "medium", "low"]), relationships: new Set(), agents: new Set(),
} as unknown as FilterValidValues);

describe("View & layers rail", () => {
  it("opens on filters, with evidence and export one tab away", () => {
    render(<GraphViewControls filters={createExpandedGraphFilters(null)} onChange={vi.fn()} onReset={vi.fn()} agentNames={[]}><p>Export controls</p></GraphViewControls>);
    fireEvent.click(screen.getByRole("button", { name: "View & layers" }));
    const tabs = screen.getByRole("tablist", { name: "View & layers sections" });
    expect(within(tabs).getByRole("tab", { name: "Filters" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("Export controls")).not.toBeInTheDocument();
    fireEvent.click(within(tabs).getByRole("tab", { name: "Evidence & export" }));
    expect(screen.getByText("Export controls")).toBeVisible();
    expect(screen.queryByRole("searchbox", { name: "Filter graph layers" })).not.toBeInTheDocument();
  });

  it("shows one filter group at a time, chosen from a row of pills", () => {
    render(<FilterPanel filters={DEFAULT_FILTERS} onChange={vi.fn()} agentNames={[]} variant="panel" />);
    const groups = screen.getByRole("group", { name: "Filter groups" });
    expect(within(groups).getByRole("button", { name: /^Layers/ })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("combobox", { name: "Minimum severity" })).not.toBeInTheDocument();
    fireEvent.click(within(groups).getByRole("button", { name: /^Severity/ }));
    expect(screen.getByRole("combobox", { name: "Minimum severity" })).toBeVisible();
    expect(screen.queryByRole("searchbox", { name: "Filter graph layers" })).not.toBeInTheDocument();
    fireEvent.click(within(groups).getByRole("button", { name: /^Traversal/ }));
    expect(screen.getByRole("combobox", { name: "Graph traversal depth" })).toBeVisible();
  });

  it("lists the layers in this graph and folds the rest behind one control; search reaches every layer", () => {
    render(<FilterPanel filters={DEFAULT_FILTERS} onChange={vi.fn()} agentNames={[]} variant="panel" validValues={valid(["agent", "server", "package"])} />);
    expect(screen.getByRole("checkbox", { name: "Agents" })).toBeVisible();
    expect(screen.getByRole("checkbox", { name: "Packages" })).toBeVisible();
    expect(screen.queryByRole("checkbox", { name: "Datasets" })).not.toBeInTheDocument();
    const more = screen.getByRole("button", { name: /outside current filters/ });
    fireEvent.click(more);
    expect(screen.getByRole("checkbox", { name: "Datasets" })).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: /Hide layers outside current filters/ }));
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter graph layers" }), { target: { value: "Data" } });
    expect(screen.getByRole("checkbox", { name: "Datasets" })).toBeVisible();
  });
});

it("counts only matching layers and distinguishes an empty search from a filtered graph", () => {
  const filters = createExpandedGraphFilters(null);
  filters.layers.package = false;
  render(<FilterPanel filters={filters} onChange={vi.fn()} agentNames={[]} variant="panel" validValues={valid(["agent", "server", "package"])} />);
  expect(screen.getByRole("button", {name: /^Layers/})).toHaveTextContent("2/3 on");
  expect(screen.getByRole("button", {name: /outside current filters/})).toHaveAttribute("aria-expanded", "false");
  fireEvent.change(screen.getByRole("searchbox", { name: "Filter graph layers" }), {target: {value: "unmatched-layer"}});
  expect(screen.getByRole("status")).toHaveTextContent("No matching layer names");
});

it("explains that changing layers leaves an estate rollup and restores focus on Escape", () => {
  render(<GraphViewControls filters={createExpandedGraphFilters()} estateSummary onChange={vi.fn()} agentNames={[]} />);
  const toggle = screen.getByRole("button", {name: "View & layers"});
  fireEvent.click(toggle);
  expect(within(screen.getByRole("dialog")).getByText(/open filtered topology/)).toBeVisible();
  fireEvent.keyDown(window, {key: "Escape"});
  expect(toggle).toHaveFocus();
});

it("distinguishes hidden layers from no matches while moving out of a rollup", () => {
  const filters = createExpandedGraphFilters();
  const {rerender} = render(<GraphViewControls filters={filters} agentNames={[]} onChange={vi.fn()} estateSummary />);
  fireEvent.click(screen.getByRole("button", {name: "View & layers"}));
  expect(screen.getAllByText(/open filtered topology/)).toHaveLength(1);
  const layers = {...filters.layers};
  for (const key of Object.keys(layers) as Array<keyof typeof layers>) layers[key] = false;
  rerender(<GraphViewControls filters={{...filters, layers}} agentNames={[]} onChange={vi.fn()} validValues={valid([])} />);
  expect(screen.getByRole("button", {name: /^Layers/})).toHaveTextContent(`0/${Object.keys(layers).length} selected`);
  expect(screen.getByRole("status")).toHaveTextContent("All layers hidden");
  expect(screen.queryByText(/No layers match/)).not.toBeInTheDocument();
});
