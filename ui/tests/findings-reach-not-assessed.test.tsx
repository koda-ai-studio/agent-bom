import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { FindingsQueueTable } from "@/components/findings-queue";
import type { EnrichedVuln } from "@/lib/findings-view";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => false }) }));
vi.mock("@/lib/asset-base", () => ({ ASSET_BASE: "" }));

function row(overrides: Partial<EnrichedVuln> = {}): EnrichedVuln {
  return {
    id: "CVE-2026-1234", severity: "critical", summary: "Fixture", packages: ["requests"], current_version: "2.0", agents: [],
    sources: ["SBOM"], advisory_sources: ["OSV"], affected_servers: [], exposed_credentials: [], reachable_tools: [],
    references: [], remediation_items: [], ...overrides,
  };
}

it("says a budget-limited row was not assessed instead of leaving the reach cell blank", () => {
  render(
    <FindingsQueueTable columnProfile="vulnerabilities" sortKey="severity" sortDir="desc" handleSort={vi.fn()}
      vulns={[row({ graph_reachable: null, epss_score: 0.4, graph_reachability_not_assessed_reason: "path_budget" })]}
      pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />,
  );
  const badge = screen.getByText("Not assessed (budget)");
  expect(badge).toHaveAttribute("title", expect.stringContaining("budget"));
});

it("says a refreshing graph left the row unassessed", () => {
  render(
    <FindingsQueueTable columnProfile="vulnerabilities" sortKey="severity" sortDir="desc" handleSort={vi.fn()}
      vulns={[row({ graph_reachable: null, graph_reachability_not_assessed_reason: "graph_refreshing" })]}
      pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />,
  );
  expect(screen.getByText("Not assessed (refreshing)")).toBeInTheDocument();
});

it("names the budget on the phone card reach field", () => {
  vi.stubGlobal("matchMedia", (query: string) => ({ matches: true, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
  try {
    render(
      <FindingsQueueTable columnProfile="vulnerabilities" sortKey="severity" sortDir="desc" handleSort={vi.fn()}
        vulns={[row({ graph_reachable: null, epss_score: 0.4, graph_reachability_not_assessed_reason: "path_budget" })]}
        pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />,
    );
    expect(screen.getByText("Not assessed (budget) · EPSS 40.0%")).toBeInTheDocument();
  } finally {
    vi.unstubAllGlobals();
  }
});
