import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PathInvestigationTabs } from "@/components/path-investigation-tabs";
import type { ExposurePath } from "@/lib/exposure-path";

const agent = { id: "agent:a", label: "agent/A", rawLabel: "agent/A", entityType: "agent", role: "agent" as const };
const target = { id: "vuln:v", label: "CVE-fixture", role: "finding" as const };
const path: ExposurePath = {
  id: "p", label: "fixture", riskScore: 1, severity: "high", source: agent, target,
  hops: [agent, target], nodeIds: [agent.id, target.id], relationships: [], edgeIds: [], findings: [target.label],
  affectedAgents: [agent.label], affectedServers: [], reachableTools: [], exposedCredentials: [],
};

const tabNames = () => screen.getAllByRole("tab").map(tab => tab.textContent);

describe("selected path investigation tabs", () => {
  it("puts every question behind one tab bar and renders only the active panel", () => {
    render(<PathInvestigationTabs path={path} receipts={<p>Receipts proof</p>} relationships={<p>Relationship proof body</p>} onConnections={vi.fn()} />);
    expect(screen.getByRole("tablist", { name: "Path investigation" })).toBeInTheDocument();
    expect(tabNames()).toEqual(["Receipts", "Hops", "CVE conditions", "Compromise", "Impact", "Activity", "Evidence & relationships"]);
    expect(screen.getAllByRole("tabpanel")).toHaveLength(1);
    expect(screen.getByRole("tab", { name: "Receipts" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Receipts proof")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Hop evidence inspector" })).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Hops" }));
    const panel = screen.getByRole("tabpanel");
    expect(panel).toHaveAttribute("aria-labelledby", screen.getByRole("tab", { name: "Hops" }).id);
    expect(within(panel).getByRole("region", { name: "Hop evidence inspector" })).toBeInTheDocument();
    expect(screen.queryByText("Receipts proof")).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Evidence & relationships" }));
    expect(screen.getByText("Relationship proof body")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Hop evidence inspector" })).toBeNull();
  });

  it("opens on hop evidence when no receipt proof is supplied and moves with arrow keys", () => {
    render(<PathInvestigationTabs path={path} relationships={null} onConnections={vi.fn()} />);
    expect(tabNames()).not.toContain("Receipts");
    expect(tabNames()).not.toContain("Evidence & relationships");
    const hops = screen.getByRole("tab", { name: "Hops" });
    expect(hops).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(hops, { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "CVE conditions" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText(/Local exploitability: not assessed/)).toBeVisible();
  });

  it("keeps the connection counts and the explorer action on the hops tab", () => {
    const open = vi.fn();
    render(<PathInvestigationTabs path={path} relationships={null} onConnections={open} />);
    expect(screen.getByText(/1 path hop · 0 matching receipts/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Explore incoming and outgoing connections" }));
    expect(open).toHaveBeenCalledOnce();
  });
});

describe("path switches", () => {
  it("resets a compromise assumption for a new path but keeps the selected tab", () => {
    const { rerender } = render(<PathInvestigationTabs path={path} relationships={null} onConnections={vi.fn()} />);
    fireEvent.click(screen.getByRole("tab", { name: "Compromise" }));
    fireEvent.click(screen.getByRole("checkbox"));
    expect(screen.getByRole("checkbox")).toBeChecked();
    rerender(<PathInvestigationTabs path={{ ...path, id: "p2", nodeIds: ["agent:a", "vuln:w"] }} relationships={null} onConnections={vi.fn()} />);
    expect(screen.getByRole("tab", { name: "Compromise" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("checkbox")).not.toBeChecked();
  });
});
