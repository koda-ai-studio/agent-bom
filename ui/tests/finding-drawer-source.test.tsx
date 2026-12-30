import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { FindingDrawer } from "@/components/finding-drawer";
import type { EnrichedVuln } from "@/lib/findings-view";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => false }) }));

const source = "sbom:/private/tmp/reference/model.cdx.json";
const base: EnrichedVuln = {
  id: "CVE-2020-14343", severity: "high", packages: ["pyyaml"], agents: [source],
  affected_servers: [source], sources: [], exposed_credentials: [], reachable_tools: [],
  references: [], advisory_sources: [], remediation_items: [],
};

it("presents SBOM artifacts as sources across overview and evidence without losing their paths", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={base} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByText("SBOM evidence; workload not identified")).toBeVisible();
  expect(screen.getByText("SBOM source: model.cdx.json")).toBeVisible();
  expect(screen.queryByText(/1 agent|1 MCP server/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText("SBOM sources")).toBeVisible();
  expect(screen.getByText(source)).toBeVisible();
  expect(screen.queryByText("Agents")).not.toBeInTheDocument();
  expect(screen.queryByText("MCP servers")).not.toBeInTheDocument();
  expect(screen.queryByText(/1 agent surface/)).not.toBeInTheDocument();
  expect(base.agents).toEqual([source]);
  expect(base.affected_servers).toEqual([source]);
});

it("keeps real agents and servers alongside separately labeled SBOM evidence", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, agents: [source, "cursor"], affected_servers: [source, "api-mcp"] }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByText("1 agent · 1 MCP server")).toBeVisible();
  expect(screen.queryByText(/workload not identified/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText("Agents")).toBeVisible();
  expect(screen.getByText("MCP servers")).toBeVisible();
  expect(screen.getByText(source)).toBeVisible();
  expect(screen.getByText(/1 agent surface/)).toBeVisible();
});


it("renders structured CWEs without mining summary prose", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, cwe_ids: ["CWE-79", "CWE-79", "CWE-89"], summary: "An unrelated CWE-999 label in advisory prose" }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText("Weaknesses")).toBeVisible();
  expect(screen.getAllByText("CWE-79")).toHaveLength(1);
  expect(screen.getByText("CWE-89")).toBeVisible();
  expect(screen.queryByText("CWE-999", { exact: true })).not.toBeInTheDocument();
});

it("keeps unreconfirmed status and collection attempt separate from original evidence", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, observation_status: "unreconfirmed", last_observed: "2026-08-01T00:00:00Z", scan_id: "baseline-scan", reconfirmation: { scan_id: "partial-candidate", attempted_at: "2026-09-01T00:00:00Z", reason_codes: ["scope_permission_denied"] } }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("note", { name: "Unreconfirmed collection evidence" })).toHaveTextContent("Current presence unconfirmed");
  expect(screen.getByText("Collection permission denied")).toBeVisible();
  expect(screen.getByText("partial-candidate")).toBeVisible();
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByRole("note", { name: "Unreconfirmed collection evidence" })).toBeVisible();
  expect(screen.getByText("baseline-scan")).toBeVisible();
  await user.click(screen.getByRole("tab", { name: "History" }));
  expect(screen.getByText("Last observed:")).toBeVisible();
});

it("qualifies a group with an observed representative and an unreconfirmed occurrence", () => {
  render(<FindingDrawer vuln={{ ...base, observation_status: "observed", unreconfirmed_occurrence_count: 1, occurrence_count: 2 }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("note", { name: "Unreconfirmed collection evidence" })).toHaveTextContent("1 finding retains earlier evidence");
  expect(screen.queryByText(/Latest attempt:/)).not.toBeInTheDocument();
});


it.each(["observed", "blocked"] as const)("qualifies %s runtime activity without claiming vulnerable-code execution", async (state) => {
  render(<FindingDrawer vuln={{ ...base, runtime_evidence: { state, observed_count: state === "observed" ? 1 : 0, blocked_count: state === "blocked" ? 1 : 0 } }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await userEvent.setup().click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText(`Related runtime activity: ${state}`)).toBeVisible();
  expect(screen.getByText("Matched agent or tool activity; this does not prove execution of the vulnerable code or exploitation.")).toBeVisible();
  expect(screen.queryByText(`Runtime ${state}`)).not.toBeInTheDocument();
});

it("does not imply runtime observation for static evidence", async () => {
  render(<FindingDrawer vuln={{ ...base, runtime_evidence: { state: "static" } }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await userEvent.setup().click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.queryByText(/Related runtime activity:/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Matched agent or tool activity/)).not.toBeInTheDocument();
});

it.each(["infra/main.tf", undefined, "/private/host/infra/main.tf", "../outside/main.tf"])("shows only explicit repository-relative IaC context: %s", async (repository_relative_path) => {
  render(<FindingDrawer vuln={{ ...base, finding_class: "misconfiguration", repository_relative_path } as EnrichedVuln} lens="trust" triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByText("Repository location")).toBeVisible();
  expect(screen.getByText(repository_relative_path === "infra/main.tf" ? "infra/main.tf" : "Unknown — no verified repository-relative location supplied")).toBeVisible();
  if (repository_relative_path?.startsWith("/") || repository_relative_path?.startsWith("..")) expect(screen.queryByText(repository_relative_path)).not.toBeInTheDocument();
});

it("shows the finding's own remediation guidance as the next action", async () => {
  const guidance = "Broker credentials through a short-lived token issuer instead of exposing them to the agent.";
  render(<FindingDrawer vuln={{ ...base, remediation_items: [{ package: "agent", ecosystem: "agent", current_version: "", fixed_version: null, action: "review", command: null, verify_command: null, references: [], risk_narrative: guidance }] }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("button", { name: "Remediate" }).className).toContain("var(--accent-contrast)");
  await userEvent.setup().click(screen.getByRole("button", { name: "Remediate" }));
  expect(screen.getByText(guidance)).toBeVisible();
  expect(screen.queryByText("Review the evidence and determine the appropriate fix.")).not.toBeInTheDocument();
});

it("keeps the generic next action only when no remediation is recorded", async () => {
  render(<FindingDrawer vuln={base} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await userEvent.setup().click(screen.getByRole("tab", { name: "Remediation" }));
  expect(screen.getByText("Review the evidence and determine the appropriate fix.")).toBeVisible();
});

it("links remediation to the current plan because a finding scan id is not a job id", async () => {
  render(<FindingDrawer vuln={{ ...base, scan_id: "showcase", fixed_version: "6.0" }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await userEvent.setup().click(screen.getByRole("tab", { name: "Remediation" }));
  const href = screen.getByRole("link", { name: "Review remediation" }).getAttribute("href");
  expect(href).toBe("/remediation?q=CVE-2020-14343");
  expect(href).not.toContain("scan=");
});

it("labels the finding-level reach score as priority, not path reachability", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, effective_reach_band: "red", effective_reach_score: 84 }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  const badge = screen.getByTestId("finding-exposure-priority");
  expect(badge).toHaveTextContent("High exposure priority · 84/100");
  expect(badge).not.toHaveTextContent(/red/i);
  expect(badge).toHaveAttribute("title", expect.stringContaining("Attack-path reachability is the hop-receipt verdict"));
  expect(screen.queryByText(/^Reach red/)).not.toBeInTheDocument();
});

it("keeps a review-only advisory match unknown despite a legacy green score", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, match_confidence_tier: "unverified_range", effective_reach_band: "green", effective_reach_score: 5, runtime_evidence: { state: "observed", observed_count: 1 } }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText("Reachability unknown")).toBeVisible();
  expect(screen.getByText("Related runtime activity: observed")).toBeVisible();
  expect(screen.queryByText(/Reach green|Reported reachability is green/i)).not.toBeInTheDocument();
  expect(screen.getByText(/advisory match needs verification/i)).toBeVisible();
});

it("groups deduplicated controls by framework and links each to its compliance control", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, framework_tags: ["cis:CIS-02.3", "generic:CIS-02.3", "fedramp:FedRAMP-SI-2", "generic:FedRAMP-SI-2"] }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  await user.click(screen.getByText("View 2 mapped controls across 2 frameworks"));
  const groups = screen.getByTestId("finding-control-groups");
  expect(groups).toHaveTextContent("CIS Controls v8 · 1");
  expect(groups).toHaveTextContent("FedRAMP Moderate · 1");
  expect(screen.getByRole("link", { name: "CIS-02.3" })).toHaveAttribute("href", "/compliance?framework=cis&control=CIS-02.3");
  expect(screen.getByRole("link", { name: "SI-2" })).toHaveAttribute("href", "/compliance?framework=fedramp&control=SI-2");
});

it("names the estate asset in words and keeps raw graph ids under technical details", async () => {
  const user = userEvent.setup();
  const vuln = { ...base, packages: ["langchain"], current_version: "0.0.150", entity_type: "package", node_id: "package:pypi:langchain@0.0.150:dce85e7272e8", finding_node_id: "vuln:demo-estate:16530e6c", finding_id: "16530e6c" };
  render(<FindingDrawer vuln={vuln} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByTestId("finding-estate-asset")).toHaveTextContent("langchain@0.0.150");
  expect(screen.getByTestId("finding-estate-asset")).toHaveTextContent("Package");
  expect(screen.getByText(vuln.node_id)).not.toBeVisible();
  await user.click(screen.getByText("Technical details"));
  expect(screen.getByText(vuln.node_id)).toBeVisible();
  expect(screen.getByText(vuln.finding_node_id)).toBeVisible();
});

it("names an issue spanning several installed versions instead of one occurrence's version", async () => {
  render(<FindingDrawer vuln={{ ...base, packages: ["ws@8.5.0"], current_version: "8.5.0", fixed_version: "8.17.1", package_versions: ["8.17.0", "8.5.0"], agents: ["cursor"], affected_servers: [] }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("Vulnerable package: ws · 2 versions");
  expect(screen.getByRole("cell", { name: "ws · 2 versions" })).toBeVisible();
  await userEvent.setup().click(screen.getByRole("tab", { name: "Remediation" }));
  expect(screen.getByText("Upgrade to 8.17.1")).toBeVisible();
  expect(screen.queryByText("8.5.0 → 8.17.1")).not.toBeInTheDocument();
});

it("labels drawer credentials as impact-filtered exposure in the overview and evidence", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={{ ...base, agents: ["cursor"], affected_servers: ["api-mcp"], exposed_credentials: ["OPENAI_API_KEY", "DATABASE_URL"] }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByText(/2 credentials exposed by impact/)).toBeVisible();
  expect(screen.queryByText(/credential reference/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByText("Credentials exposed by impact")).toBeVisible();
});


it("labels repeated scans separately from findings in an issue", async () => {
  render(<FindingDrawer vuln={{ ...base, scan_count: 3, occurrence_count: 2 }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await userEvent.setup().click(screen.getByRole("tab", { name: "History" }));
  expect(screen.getByLabelText("Scans observed: 3")).toHaveTextContent("3");
  expect(screen.getByLabelText("Findings in this issue: 2")).toHaveTextContent("2");
});

it("keeps impact with the evidence, out of the overview, and offers an explicit width control", async () => {
  const user = userEvent.setup();
  render(<FindingDrawer vuln={base} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual(["Overview", "Remediation", "Evidence", "History"]);
  expect(screen.queryByRole("heading", { name: "Impact and attack conditions" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByRole("heading", { name: "Impact and attack conditions" })).toBeVisible();
  const panel = screen.getByRole("dialog").querySelector("aside")!;
  await user.click(screen.getByRole("button", { name: "Expand drawer" }));
  expect(panel.style.width).not.toBe("");
  await user.click(screen.getByRole("button", { name: "Reset drawer width" }));
  expect(panel.style.width).toBe("");
});

it("names the scan that resolved a finding, and nothing for an open one", async () => {
  const user = userEvent.setup();
  const resolved = { ...base, scan_id: "scan-saw-it", lifecycle_status: "resolved", resolved_at: "2026-10-03T10:00:00+00:00", resolution_reason: "no_longer_detected", resolved_by_scan_id: "scan-cleared-it" };
  const { unmount } = render(<FindingDrawer vuln={resolved} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "Evidence" }));
  expect(screen.getByLabelText("Scan: scan-saw-it")).toBeVisible();
  await user.click(screen.getByRole("tab", { name: "History" }));
  expect(screen.getByLabelText("Resolved by scan: scan-cleared-it")).toBeVisible();
  unmount();
  render(<FindingDrawer vuln={{ ...base, lifecycle_status: "open", resolved_by_scan_id: null }} triage={undefined} triageBusy={false} onTriageDecision={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "History" }));
  expect(screen.queryByText("Resolved by scan:")).not.toBeInTheDocument();
});
