import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { FindingDrawer } from "@/components/finding-drawer";
import { findingDrawerFacts } from "@/components/finding-drawer/facts";
import { findingDrawerHeading } from "@/lib/finding-drawer-heading";
import type { EnrichedVuln } from "@/lib/findings-view";
import type { LaneFinding } from "@/components/finding-lane-table";

const auth = vi.hoisted(() => ({ canTriage: true }));
vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => auth.canTriage }) }));

const vuln: EnrichedVuln = {
  id: "CVE-2026-44492", severity: "high", finding_class: "vulnerability", finding_type: "cve",
  packages: ["axios"], current_version: "0.21.1", fixed_version: "0.21.2",
  agents: ["cursor", "claude-desktop"], affected_servers: ["files-mcp"],
  sources: ["osv"], advisory_sources: ["ghsa"], detection_source: "osv",
  exposed_credentials: [], reachable_tools: [], references: [], remediation_items: [],
  cvss_score: 8.1, epss_score: 0.42, is_kev: true,
  lifecycle_status: "open", first_seen: "2026-10-01T10:00:00Z", last_observed: "2026-11-30T10:00:00Z",
  framework_tags: ["cis:CIS-02.3", "fedramp:FedRAMP-SI-2"],
  summary: "Server-side request forgery in axios.",
};

const minimal: EnrichedVuln = {
  id: "CVE-2020-14343", severity: "medium", packages: ["asset"], agents: [], affected_servers: [],
  sources: [], advisory_sources: [], exposed_credentials: [], reachable_tools: [], references: [], remediation_items: [],
};

function renderDrawer(finding: EnrichedVuln, onTriageDecision = vi.fn()) {
  render(<FindingDrawer vuln={finding} triage={undefined} triageBusy={false} onTriageDecision={onTriageDecision} onClose={vi.fn()} />);
  return { onTriageDecision, dialog: screen.getByRole("dialog") };
}

beforeEach(() => { auth.canTriage = true; });

describe("finding drawer header", () => {
  it("leads with a plain-language title and a type line instead of the generic eyebrow", () => {
    const { dialog } = renderDrawer(vuln);
    const heading = within(dialog).getByRole("heading", { level: 2 });
    expect(heading).toHaveTextContent("Vulnerable package: axios 0.21.1");
    expect(within(dialog).getByText("Vulnerability · CVE-2026-44492")).toBeVisible();
    expect(within(dialog).queryByText(/Evidence drawer/i)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/VEX decisioning/)).not.toBeInTheDocument();
    expect(within(dialog).getByTestId("finding-type-icon")).toHaveClass("bg-[color:var(--severity-high-bg)]");
    expect(within(dialog).getByTestId("finding-severity-chip")).toHaveTextContent("high");
    expect(within(dialog).getByRole("button", { name: "Expand drawer" })).toBeVisible();
    expect(within(dialog).getAllByRole("button", { name: "Close" }).length).toBeGreaterThan(0);
  });

  it("names a misconfiguration by its rule title with the rule id on the type line", () => {
    const finding: LaneFinding = { ...minimal, id: "Public storage policy", finding_class: "misconfiguration", finding_type: "cloud_misconfiguration", lane_evidence: { rule: "S3.8" } };
    expect(findingDrawerHeading(finding)).toEqual({ title: "Public storage policy", typeLine: "Misconfiguration · S3.8", kind: "misconfiguration" });
  });

  it("names an exposed secret without inventing a package", () => {
    const finding: EnrichedVuln = { ...minimal, id: "AWS access key in .env", finding_class: "secret" };
    expect(findingDrawerHeading(finding)).toEqual({ title: "AWS access key in .env", typeLine: "Secret", kind: "secret" });
  });
});

describe("finding drawer actions", () => {
  it("reuses the existing triage decisions and their arguments", async () => {
    const user = userEvent.setup();
    const { onTriageDecision, dialog } = renderDrawer(vuln);
    const actions = within(dialog).getByRole("toolbar", { name: "Finding actions" });
    await user.click(within(actions).getByRole("button", { name: "Investigate" }));
    await user.click(within(actions).getByRole("button", { name: "Affected" }));
    await user.click(within(actions).getByRole("button", { name: "Not affected" }));
    expect(onTriageDecision.mock.calls).toEqual([
      [vuln, "under_investigation"],
      [vuln, "affected"],
      [vuln, "not_affected", "vulnerable_code_not_in_execute_path"],
    ]);
  });

  it("disables triage for a role without exception management", () => {
    auth.canTriage = false;
    const { dialog } = renderDrawer(vuln);
    const actions = within(dialog).getByRole("toolbar", { name: "Finding actions" });
    for (const name of ["Investigate", "Affected", "Not affected"]) expect(within(actions).getByRole("button", { name })).toBeDisabled();
  });

  it("opens the remediation tab from the primary action and offers investigation, copy link and overflow", async () => {
    const user = userEvent.setup();
    const { dialog } = renderDrawer(vuln);
    const actions = within(dialog).getByRole("toolbar", { name: "Finding actions" });
    await user.click(within(actions).getByRole("button", { name: "Remediate" }));
    expect(within(dialog).getByRole("tab", { name: "Remediation" })).toHaveAttribute("aria-selected", "true");
    expect(within(dialog).getByText("0.21.1 → 0.21.2")).toBeVisible();
    expect(within(actions).getByRole("link", { name: /Open in investigation/ })).toHaveAttribute("href", expect.stringContaining("/security-graph"));
    expect(within(actions).getByRole("button", { name: "Copy link to this finding" })).toBeVisible();
    await user.click(within(actions).getByRole("button", { name: "More actions" }));
    const menu = within(dialog).getByRole("menu", { name: "More actions" });
    expect(within(menu).getByRole("menuitem", { name: "Review remediation plan" })).toHaveAttribute("href", "/remediation?q=CVE-2026-44492");
    expect(within(menu).getByRole("menuitem", { name: "Copy finding ID" })).toBeVisible();
  });
});

describe("finding drawer facts", () => {
  it("summarises the fields the finding carries", () => {
    const { dialog } = renderDrawer(vuln);
    const facts = within(dialog).getByRole("list", { name: "Finding facts" });
    const labels = within(facts).getAllByRole("term").map((node) => node.textContent);
    expect(labels).toEqual(["ID", "Source", "Severity", "Status", "First seen", "Last seen", "Affected asset", "Reach", "Frameworks", "KEV"]);
    expect(within(facts).getByText("osv · ghsa")).toBeVisible();
    expect(within(facts).getByText("high · CVSS 8.1 · EPSS 42.0%")).toBeVisible();
    expect(within(facts).getByText("2 agents · 1 MCP server")).toBeVisible();
    expect(within(facts).getByText("Known exploited")).toBeVisible();
  });

  it("omits every field the finding does not supply instead of faking it", () => {
    const facts = findingDrawerFacts(minimal);
    expect(facts.map((fact) => fact.label)).toEqual(["ID", "Severity"]);
    expect(facts.some((fact) => /unavailable|unknown|—/i.test(fact.value))).toBe(false);
  });

  it("keeps the finding type out of Source and names unmapped controls instead of a generic bucket", () => {
    const facts = findingDrawerFacts({ ...minimal, finding_type: "cloud_misconfiguration", detection_source: "cspm", sources: ["cspm", "cloud_misconfiguration"], framework_tags: ["cis:CIS-2.1.5", "SOC2-CC6.6"] });
    expect(facts.find((fact) => fact.label === "Source")?.value).toBe("cspm");
    expect(facts.find((fact) => fact.label === "Frameworks")?.value).toBe("CIS Controls v8 · SOC2-CC6.6");
  });
});

describe("finding drawer overview description", () => {
  it("shows the description rather than repeating the title", () => {
    const finding: EnrichedVuln = { ...minimal, id: "Storage bucket allows public read access", finding_class: "misconfiguration", summary: "Storage bucket allows public read access", description: "The bucket policy grants read access to all principals." };
    const { dialog } = renderDrawer(finding);
    expect(within(dialog).getByText("The bucket policy grants read access to all principals.")).toBeVisible();
    expect(within(dialog).getAllByText("Storage bucket allows public read access")).toHaveLength(1);
  });
});

describe("finding drawer tabs", () => {
  it("maps the content into overview, remediation, evidence and history", async () => {
    const user = userEvent.setup();
    const { dialog } = renderDrawer(vuln);
    expect(within(dialog).getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Overview", "Remediation", "Evidence", "History"]);
    const asset = within(dialog).getByRole("table", { name: "Affected asset" });
    expect(within(asset).getByRole("cell", { name: "axios@0.21.1" })).toBeVisible();
    expect(within(asset).getByRole("link", { name: "Open asset axios@0.21.1" })).toHaveAttribute("href", expect.stringContaining("/security-graph"));
    expect(within(dialog).getByText("Server-side request forgery in axios.")).toBeVisible();

    await user.click(within(dialog).getByRole("tab", { name: "Remediation" }));
    expect(within(dialog).getByText("Next action")).toBeVisible();
    expect(within(dialog).getByRole("link", { name: "Review remediation" })).toHaveAttribute("href", "/remediation?q=CVE-2026-44492");

    await user.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    expect(within(dialog).getByRole("heading", { name: "Impact and attack conditions" })).toBeVisible();
    expect(within(dialog).getByText("Security intelligence")).toBeVisible();

    await user.click(within(dialog).getByRole("tab", { name: "History" }));
    expect(within(dialog).getByText("Lifecycle")).toBeVisible();
    expect(within(dialog).getByLabelText(/^First seen:/)).toBeVisible();
  });

  it("shows a one-line empty history when nothing was recorded", async () => {
    const user = userEvent.setup();
    const { dialog } = renderDrawer(minimal);
    await user.click(within(dialog).getByRole("tab", { name: "History" }));
    expect(within(dialog).getByText("No lifecycle or triage history recorded for this finding yet.")).toBeVisible();
  });

  it("collapses long lists behind a count instead of a vertical tower", async () => {
    const user = userEvent.setup();
    const agents = Array.from({ length: 20 }, (_, index) => `agent-${index + 1}`);
    const { dialog } = renderDrawer({ ...vuln, agents });
    await user.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    expect(within(dialog).getByText("agent-8")).toBeVisible();
    expect(within(dialog).queryByText("agent-9")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Show all 20 agents" }));
    expect(within(dialog).getByText("agent-20")).toBeVisible();
  });
});

describe("finding drawer width", () => {
  it("takes about 60% of a desktop viewport with a 640px floor and dims the list lightly", () => {
    const { dialog } = renderDrawer(vuln);
    const panel = dialog.querySelector("aside")!;
    expect(panel).toHaveClass("w-full", "max-w-none", "lg:w-[60vw]", "lg:min-w-[640px]");
    expect(dialog).toHaveClass("bg-black/20");
    expect(dialog).not.toHaveClass("bg-black/45");
  });
});
