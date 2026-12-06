import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { FindingsQueueTable } from "@/components/findings-queue";
import type { EnrichedVuln } from "@/lib/findings-view";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => false }) }));

const LONG_VERIFY = "pip show requests | grep -E '^Version: 2\\.32\\.4$' && pip-audit --strict";

function row(overrides: Partial<EnrichedVuln> = {}): EnrichedVuln {
  return {
    id: "CVE-remediation", severity: "high", summary: "Fixture finding", packages: ["requests"], current_version: "2.0", agents: [],
    sources: ["SBOM", "CVE"], detection_source: "SBOM", finding_type: "CVE", advisory_sources: ["OSV"],
    affected_servers: [], exposed_credentials: [], reachable_tools: [], references: [], remediation_items: [],
    fixed_version: "2.32.4", last_observed: "2026-09-01T00:00:00Z",
    ...overrides,
  };
}

function mount(vuln: EnrichedVuln) {
  return render(
    <FindingsQueueTable columnProfile="all" vulns={[vuln]} sortKey="severity" sortDir="desc" handleSort={vi.fn()}
      pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />,
  );
}

it("prints nothing when a fix exists but no verify command does", () => {
  mount(row());
  expect(screen.queryByText(/verify command/i)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Verify fix/ })).not.toBeInTheDocument();
  expect(screen.getByText("Upgrade 2.32.4")).toBeInTheDocument();
});

it("offers the real verify command as a copy action with the full command in the tooltip", () => {
  const item = { package: "requests", verify_command: LONG_VERIFY } as unknown as EnrichedVuln["remediation_items"][number];
  mount(row({ remediation_items: [item] }));
  const verify = screen.getByRole("button", { name: /Verify fix/ });
  expect(verify).toHaveAttribute("title", expect.stringContaining(LONG_VERIFY));
  expect(screen.queryByText(`Verify: ${LONG_VERIFY}`)).not.toBeInTheDocument();
});

it("shows a quiet dash with the reason when neither a fix nor a command exists", () => {
  const { container } = mount(row({ fixed_version: undefined }));
  expect(screen.queryByText("Fix not provided")).not.toBeInTheDocument();
  expect(container.querySelector('[data-quiet-dash][title="No fixed version is recorded by the advisory"]')).toHaveTextContent("—");
  expect(screen.queryByRole("button", { name: /Verify fix/ })).not.toBeInTheDocument();
});

vi.mock("@/lib/asset-base", () => ({ ASSET_BASE: "/agent-bom/demo" }));

it("keeps the package drill-down link inside the deployment prefix and names the agent in the +N chip", () => {
  mount(row({ agents: ["sample-agent"] }));
  expect(screen.getByRole("link", { name: "requests@2.0" })).toHaveAttribute("href", "/agent-bom/demo/findings?q=requests");
  expect(screen.getByRole("button", { name: "1 more affected: sample-agent" })).toHaveTextContent("+1");
});
