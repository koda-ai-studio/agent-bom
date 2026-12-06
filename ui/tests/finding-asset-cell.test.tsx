import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { FindingsQueueTable } from "@/components/findings-queue";
import type { EnrichedVuln } from "@/lib/findings-view";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => false }) }));
vi.mock("@/lib/asset-base", () => ({ ASSET_BASE: "" }));

afterEach(() => vi.unstubAllGlobals());

function row(overrides: Partial<EnrichedVuln> = {}): EnrichedVuln {
  return {
    id: "CVE-2021-3749", severity: "high", summary: "Inefficient regular expression complexity", packages: ["axios"], current_version: "0.21.1",
    agents: ["Desktop First-Run Workspace", "project:agent-bom-first-run"], sources: ["SBOM"], advisory_sources: ["OSV"],
    affected_servers: [], exposed_credentials: [], reachable_tools: [], references: [], remediation_items: [], ...overrides,
  };
}

function mount(vuln: EnrichedVuln, onSelect = vi.fn()) {
  render(
    <FindingsQueueTable columnProfile="vulnerabilities" vulns={[vuln]} sortKey="severity" sortDir="desc" handleSort={vi.fn()}
      pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={onSelect} />,
  );
  return screen.getByTestId("finding-asset-cell");
}

it("shows one asset name and a +N chip naming the other agents instead of a stacked link list", () => {
  const onSelect = vi.fn();
  const cell = mount(row(), onSelect);
  const name = within(cell).getByTestId("finding-asset-name");
  expect(name).toHaveTextContent("axios@0.21.1");
  expect(name).toHaveAttribute("title", expect.stringContaining("axios@0.21.1"));
  expect(name.className).toContain("truncate");
  const chip = within(cell).getByRole("button", { name: /2 more affected/ });
  expect(chip).toHaveTextContent("+2");
  expect(chip).toHaveAccessibleName(expect.stringContaining("Desktop First-Run Workspace"));
  expect(chip).toHaveAccessibleName(expect.stringContaining("project:agent-bom-first-run"));
  expect(chip).toHaveAttribute("title", chip.getAttribute("aria-label"));
  expect(cell.querySelector("ul, ol, li")).toBeNull();
  expect(within(cell).queryByText("Desktop First-Run Workspace")).not.toBeInTheDocument();
  expect(within(cell).queryAllByRole("link").length).toBeLessThanOrEqual(1);
  fireEvent.click(chip);
  expect(onSelect).toHaveBeenCalledTimes(1);
});

it("shows no chip when the finding records a single asset", () => {
  const cell = mount(row({ agents: [] }));
  expect(within(cell).getByTestId("finding-asset-name")).toHaveTextContent("axios@0.21.1");
  expect(within(cell).queryByRole("button")).not.toBeInTheDocument();
});

it("counts other packages and MCP servers in the chip and does not repeat the primary agent", () => {
  const cell = mount(row({ packages: [], agents: ["agent-a", "agent-b"], affected_servers: ["etl-server"] }));
  expect(within(cell).getByTestId("finding-asset-name")).toHaveTextContent("agent-a");
  const chip = within(cell).getByRole("button", { name: /2 more affected/ });
  expect(chip).toHaveAccessibleName(expect.stringContaining("agent-b"));
  expect(chip).toHaveAccessibleName(expect.stringContaining("etl-server"));
  expect(chip.getAttribute("aria-label")).not.toMatch(/agent-a\b/);
});

it("bounds the chip label for very wide findings and points to the details for the rest", () => {
  const agents = Array.from({ length: 40 }, (_, index) => `team-agent-${index + 1}`);
  const cell = mount(row({ agents }));
  const chip = within(cell).getByRole("button", { name: /40 more affected/ });
  expect(chip).toHaveTextContent("+40");
  expect(chip.getAttribute("aria-label")).toContain("team-agent-1,");
  expect(chip.getAttribute("aria-label")).not.toContain("team-agent-40");
  expect(chip.getAttribute("aria-label")).toMatch(/and 15 more in the finding details/);
});

it("keeps reach and remediation on one line each", () => {
  mount(row({ is_kev: true, epss_score: 0.72, fixed_version: "0.21.2", lifecycle_status: "reopened" }));
  const reach = screen.getByTestId("finding-reach-line");
  expect(reach.className).toContain("flex-nowrap");
  expect(reach).toHaveTextContent(/KEV.*EPSS 72\.0%.*2 agents/);
  const remediation = screen.getByTestId("finding-remediation-line");
  expect(remediation.className).toContain("truncate");
  expect(remediation).toHaveAttribute("title", expect.stringContaining("Upgrade 0.21.2"));
});

it("applies the same +N rule on the phone card", () => {
  vi.stubGlobal("matchMedia", (query: string) => ({ matches: true, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
  const cell = mount(row());
  expect(within(cell).getByTestId("finding-asset-name")).toHaveTextContent("axios@0.21.1");
  expect(within(cell).getByRole("button", { name: /2 more affected/ })).toHaveTextContent("+2");
  expect(within(cell).queryByText(/Desktop First-Run Workspace/)).not.toBeInTheDocument();
});
