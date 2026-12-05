import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { FindingsQueueTable } from "@/components/findings-queue";
import type { EnrichedVuln } from "@/lib/findings-view";

const capability = vi.hoisted(() => ({ value: true }));
vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ hasCapability: () => capability.value }) }));

function row(overrides: Partial<EnrichedVuln> = {}): EnrichedVuln {
  return {
    id: "CVE-2025-29927", finding_id: "f-1", severity: "critical", summary: "Authorization bypass in middleware",
    packages: ["next"], current_version: "15.2.2", agents: [], sources: ["SBOM"], detection_source: "SBOM",
    finding_type: "CVE", advisory_sources: ["OSV"], affected_servers: [], exposed_credentials: [], reachable_tools: [],
    references: [], remediation_items: [], fixed_version: "15.2.3",
    ...overrides,
  } as EnrichedVuln;
}

const rows = [
  row(),
  row({ id: "CVE-2024-23334", finding_id: "f-2", severity: "high", summary: "Path traversal in static routes", packages: ["aiohttp"], current_version: "3.9.1", agents: ["claude-desktop", "cursor"], exposed_credentials: ["OPENAI_API_KEY"] }),
  row({ id: "CVE-2023-0003", finding_id: "f-3", severity: "medium", summary: "", description: "", packages: ["left-pad"], current_version: "1.0", agents: ["cursor"], fixed_version: undefined }),
];

function mount(vulns: EnrichedVuln[] = rows, overrides: Record<string, unknown> = {}) {
  const props = {
    columnProfile: "all" as const, vulns, sortKey: "severity" as const, sortDir: "desc" as const, handleSort: vi.fn(),
    pendingExceptions: new Set<string>(), onMarkFP: vi.fn(), selectedId: null, onSelect: vi.fn(), ...overrides,
  };
  const view = render(<FindingsQueueTable {...props} />);
  return { ...view, props };
}

beforeEach(() => { localStorage.clear(); capability.value = true; });
afterEach(() => { vi.unstubAllGlobals(); });

describe("row identity", () => {
  it("leads with a plain-language title, keeps the advisory id in mono, and keeps the OSV link", () => {
    mount([rows[0]!]);
    const open = screen.getByRole("button", { name: "Authorization bypass in middleware" });
    expect(open).toBeInTheDocument();
    const id = screen.getByText("CVE-2025-29927");
    expect(id.className).toMatch(/font-mono/);
    expect(screen.getByRole("link", { name: /OSV/ })).toHaveAttribute("href", expect.stringContaining("CVE-2025-29927"));
  });

  it("falls back to package, version and type when no summary is recorded", () => {
    mount([rows[2]!]);
    expect(screen.getByRole("button", { name: "Vulnerable package: left-pad 1.0" })).toBeInTheDocument();
  });

  it("shows occurrences as a compact asset badge that still expands the list", () => {
    mount([row({ occurrence_count: 3, occurrences: [{ finding_id: "o1", asset: { name: "api-gateway" } }] as EnrichedVuln["occurrences"] })]);
    const badge = screen.getByRole("button", { name: "Show 3 assets" });
    expect(badge).toHaveTextContent("3 assets");
    expect(screen.queryByText(/3 findings/)).not.toBeInTheDocument();
    fireEvent.click(badge);
    expect(screen.getByText("api-gateway")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Hide 3 assets" })).toHaveAttribute("aria-expanded", "true");
  });
});

describe("quiet cells", () => {
  it("never prints repeated unavailable copy; an em dash carries the reason", () => {
    const { container } = mount([rows[2]!]);
    fireEvent.click(screen.getByRole("button", { name: "Columns" }));
    for (const key of ["Reach / exploit", "Owner / SLA", "Control mapping", "Disposition / attestation", "Affected scope"]) {
      const box = screen.getByRole("checkbox", { name: key });
      if (!(box as HTMLInputElement).checked) fireEvent.click(box);
    }
    fireEvent.keyDown(document, { key: "Escape" });
    const table = screen.getByRole("table");
    for (const noise of ["No verify command", "Attestation unavailable", "SLA unavailable", "Unavailable", "Fix not provided", "Request false-positive review"]) {
      expect(within(table).queryByText(noise, { exact: false })).not.toBeInTheDocument();
    }
    const dashes = [...container.querySelectorAll("[data-quiet-dash]")];
    expect(dashes.length).toBeGreaterThan(0);
    for (const dash of dashes) {
      expect(dash.textContent).toBe("—");
      expect(dash.getAttribute("title")).toBeTruthy();
    }
  });

  it("names the agents and credentials a finding reaches in the reach cell", () => {
    mount([rows[1]!], { columnProfile: "vulnerabilities" });
    const reach = screen.getByText("2 agents · 1 credential");
    expect(reach).toHaveAttribute("title", expect.stringContaining("OPENAI_API_KEY"));
  });
});

describe("compact evidence", () => {
  it("keeps the reach badge to reach and hops, with the reaching source in the tooltip", () => {
    mount([row({ graph_reachable: true, graph_min_hop_distance: 2, graph_reachable_from: ["agent:member-copilot-ui-02"], epss_score: 0.011, agents: ["cursor"] })], { columnProfile: "vulnerabilities" });
    const badge = screen.getByText("Reachable · 2 hops");
    expect(badge.textContent).toBe("Reachable · 2 hops");
    expect(badge).toHaveAttribute("title", expect.stringContaining("member-copilot-ui-02"));
    expect(screen.queryByText(/via /)).not.toBeInTheDocument();
    // Exploit score and reach summary share one line under the badge.
    expect(screen.getByText("EPSS 1.1%").parentElement).toContainElement(screen.getByText("1 agent"));
  });

  it("shows the remediation lifecycle only when it adds information", () => {
    const { rerender } = mount([row({ lifecycle_status: "open" })]);
    expect(within(screen.getByRole("table")).queryByText("Open")).not.toBeInTheDocument();
    for (const [status, extra, text] of [["reopened", {}, "Reopened"], ["open", { stale: true }, "Stale"], ["resolved", { resolved_at: "2026-09-01T00:00:00Z" }, /^Resolved · /]] as const) {
      rerender(<FindingsQueueTable columnProfile="all" vulns={[row({ lifecycle_status: status, ...extra })]} sortKey="severity" sortDir="desc" handleSort={vi.fn()}
        pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />);
      expect(within(screen.getByRole("table")).getByText(text)).toBeInTheDocument();
    }
  });
});

describe("row actions", () => {
  it("offers Verify fix only when a verify command exists, and copies it", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    const command = "pip show requests | grep 2.32.4";
    mount([row({ remediation_items: [{ package: "next", verify_command: command } as EnrichedVuln["remediation_items"][number]] }), rows[2]!]);
    const buttons = screen.getAllByRole("button", { name: /Verify fix/ });
    expect(buttons).toHaveLength(1);
    expect(buttons[0]).toHaveAttribute("title", expect.stringContaining(command));
    await act(async () => { fireEvent.click(buttons[0]!); });
    expect(writeText).toHaveBeenCalledWith(command);
  });

  it("puts Investigate, Request exception and Copy ID behind the row overflow menu", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    const { props } = mount([rows[0]!]);
    const trigger = screen.getByRole("button", { name: "Actions for CVE-2025-29927" });
    expect(trigger).toHaveAttribute("aria-haspopup", "menu");
    fireEvent.click(trigger);
    const menu = screen.getByRole("menu");
    expect(within(menu).getAllByRole("menuitem").map((item) => item.textContent)).toEqual(["Investigate", "Request exception", "Copy ID"]);
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Request exception" }));
    expect(props.onMarkFP).toHaveBeenCalledWith("CVE-2025-29927", "next");
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    fireEvent.click(trigger);
    await act(async () => { fireEvent.click(screen.getByRole("menuitem", { name: "Copy ID" })); });
    expect(writeText).toHaveBeenCalledWith("CVE-2025-29927");
    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole("menuitem", { name: "Investigate" }));
    expect(props.onSelect).toHaveBeenCalledWith("f-1");
  });

  it("keeps the capability check and the approval-pending state", () => {
    capability.value = false;
    mount([rows[0]!]);
    fireEvent.click(screen.getByRole("button", { name: "Actions for CVE-2025-29927" }));
    const request = screen.getByRole("menuitem", { name: "Request exception" });
    expect(request).toBeDisabled();
    expect(request).toHaveAttribute("title", expect.stringMatching(/role required/i));
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    document.body.innerHTML = "";
    capability.value = true;
    mount([rows[0]!], { pendingExceptions: new Set(["CVE-2025-29927:next"]) });
    expect(screen.getByText("Approval pending")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Actions for CVE-2025-29927" }));
    expect(screen.getByRole("menuitem", { name: "Exception approval pending" })).toBeDisabled();
  });
});

describe("grouping", () => {
  it("groups the current page by agent with severity counts, labeled as page-scoped, and persists the choice", () => {
    const view = mount();
    const toggle = screen.getByRole("radiogroup", { name: "Group findings" });
    expect(within(toggle).getByRole("radio", { name: "All" })).toBeChecked();
    fireEvent.click(within(toggle).getByRole("radio", { name: "By agent" }));
    const active = within(toggle).getByRole("radio", { name: "By agent" });
    expect(active.className).toMatch(/border-outline-strong/);
    expect(active.className).toMatch(/bg-surface-elevated/);
    expect(active.className).toMatch(/text-foreground/);
    expect(within(toggle).getByRole("radio", { name: "All" }).className).toMatch(/border-transparent/);
    expect(screen.getByText(/grouped within this page/i)).toBeInTheDocument();
    const cursor = screen.getByRole("button", { name: /^Cursor/ });
    expect(cursor).toHaveAttribute("aria-expanded", "true");
    expect(cursor).toHaveTextContent("2");
    expect(cursor).toHaveTextContent(/H\s*1/);
    expect(cursor).toHaveTextContent(/M\s*1/);
    fireEvent.click(cursor);
    expect(cursor).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: /^No agent linked/ })).toBeInTheDocument();
    view.unmount();
    mount();
    expect(within(screen.getByRole("radiogroup", { name: "Group findings" })).getByRole("radio", { name: "By agent" })).toBeChecked();
  });

  it("groups by asset", () => {
    mount();
    fireEvent.click(screen.getByRole("radio", { name: "By asset" }));
    expect(screen.getByRole("button", { name: /^next@15\.2\.2/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^aiohttp@3\.9\.1/ })).toBeInTheDocument();
  });
});

describe("bulk selection", () => {
  it("selects rows and the whole page, then exports only the selected loaded rows", () => {
    const created: Blob[] = [];
    vi.stubGlobal("URL", { ...URL, createObjectURL: vi.fn((blob: Blob) => { created.push(blob); return "blob:x"; }), revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    mount();
    expect(screen.queryByRole("region", { name: "Bulk actions" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select CVE-2025-29927" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select CVE-2024-23334" }));
    const bar = screen.getByRole("region", { name: "Bulk actions" });
    expect(bar).toHaveTextContent("2 selected");
    const all = screen.getByRole("checkbox", { name: "Select all findings on this page" });
    expect((all as HTMLInputElement).indeterminate).toBe(true);
    fireEvent.click(within(bar).getByRole("button", { name: "Export CSV" }));
    expect(click).toHaveBeenCalled();
    expect(created).toHaveLength(1);
    return created[0]!.text().then((text) => {
      expect(text).toContain("CVE-2025-29927");
      expect(text).toContain("CVE-2024-23334");
      expect(text).not.toContain("CVE-2023-0003");
      fireEvent.click(all);
      expect(bar).toHaveTextContent("3 selected");
      fireEvent.click(all);
      expect(screen.queryByRole("region", { name: "Bulk actions" })).not.toBeInTheDocument();
      click.mockRestore();
    });
  });

  it("requests exceptions for every selected row that is not already pending, behind the same capability", async () => {
    const onMarkFP = vi.fn(() => Promise.resolve());
    mount(rows, { onMarkFP, pendingExceptions: new Set(["CVE-2024-23334:aiohttp"]) });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all findings on this page" }));
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Request exception (2)" })); });
    expect(onMarkFP.mock.calls).toEqual([["CVE-2025-29927", "next"], ["CVE-2023-0003", "left-pad"]]);
    document.body.innerHTML = "";
    capability.value = false;
    mount();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all findings on this page" }));
    expect(screen.getByRole("button", { name: /Request exception/ })).toBeDisabled();
  });

  it("drops selections that leave the page", () => {
    const view = mount();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select CVE-2025-29927" }));
    view.rerender(<FindingsQueueTable columnProfile="all" vulns={[rows[1]!]} sortKey="severity" sortDir="desc" handleSort={vi.fn()}
      pendingExceptions={new Set()} onMarkFP={vi.fn()} selectedId={null} onSelect={vi.fn()} />);
    expect(screen.queryByRole("region", { name: "Bulk actions" })).not.toBeInTheDocument();
  });
});
