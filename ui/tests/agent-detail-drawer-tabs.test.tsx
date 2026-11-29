import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/app/agents/agent-blast-summary", () => ({ AgentBlastSummary: () => <p>blast-radius-stub</p> }));

import { AgentDetailDrawer } from "@/app/agents/agent-detail-drawer";
import type { Agent } from "@/lib/api";

const server = (index: number) => ({
  name: `srv-${String(index).padStart(2, "0")}`,
  transport: "stdio",
  command: "npx",
  args: [`pkg-${index}`],
  env: { [`TOKEN_${index}`]: "super-secret-value" },
  credential_env_vars: [`TOKEN_${index}`],
  packages: [{ name: `pkg-${index}`, version: "1.0.0", ecosystem: "npm" }],
  tools: [{ name: `tool_${index}_a` }, { name: `tool_${index}_b` }],
});

const fleetAgent = (servers: number) =>
  ({
    name: "fleet-host",
    canonical_id: "agent-fleet",
    agent_type: "claude-desktop",
    source: "fleet",
    mcp_servers: Array.from({ length: servers }, (_, i) => server(i + 1)),
    discovery_provenance: { source_type: "local", collector: "fs" },
  }) as unknown as Agent;

const open = (agent: Agent) => render(<AgentDetailDrawer agent={agent} open onClose={() => {}} />);
const tab = (name: RegExp) => screen.getByRole("tab", { name });

describe("agent drawer is tabbed, not one long scroll", () => {
  it("opens on Overview with the summary strip and blast radius, and no server cards", () => {
    open(fleetAgent(25));
    expect(screen.getByRole("tablist", { name: "Agent detail sections" })).toBeInTheDocument();
    expect(tab(/^Overview/)).toHaveAttribute("aria-selected", "true");
    for (const label of [/^Servers/, /^Packages/, /^Tools/, /^Credentials/, /^Provenance/]) expect(tab(label)).toBeInTheDocument();
    expect(screen.getByText("blast-radius-stub")).toBeInTheDocument();
    expect(screen.queryByText("srv-01")).not.toBeInTheDocument();
  });

  it("puts the tab bar in the drawer's fixed navigation, outside the scrolling body", () => {
    open(fleetAgent(3));
    const tablist = screen.getByRole("tablist", { name: "Agent detail sections" });
    const body = screen.getByTestId("agent-detail-fleet-host");
    expect(body.contains(tablist)).toBe(false);
  });

  it("stat tiles jump to their tab", () => {
    open(fleetAgent(3));
    fireEvent.click(screen.getByRole("button", { name: /^Tools/ }));
    expect(tab(/^Tools/)).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("tool_1_a")).toBeInTheDocument();
  });

  it("lists servers as dense paginated rows with one expanded at a time", () => {
    open(fleetAgent(25));
    fireEvent.click(tab(/^Servers/));
    expect(screen.getByText("Servers and manifests")).toBeInTheDocument();
    const rows = () => screen.getAllByTestId("agent-server-row");
    expect(rows()).toHaveLength(10);
    expect(screen.getByText("Page 1 of 3 (25 servers)")).toBeInTheDocument();
    expect(screen.queryByText("Credential-backed env vars")).not.toBeInTheDocument();

    const first = within(rows()[0]!).getByRole("button", { name: /srv-01/ });
    fireEvent.click(first);
    expect(first).toHaveAttribute("aria-expanded", "true");
    expect(screen.getAllByText("Credential-backed env vars")).toHaveLength(1);
    expect(screen.getByText("npx pkg-1")).toBeInTheDocument();

    const second = within(rows()[1]!).getByRole("button", { name: /srv-02/ });
    fireEvent.click(second);
    expect(first).toHaveAttribute("aria-expanded", "false");
    expect(second).toHaveAttribute("aria-expanded", "true");
    expect(screen.getAllByText("Credential-backed env vars")).toHaveLength(1);

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText("Page 2 of 3 (25 servers)")).toBeInTheDocument();
    expect(within(rows()[0]!).getByText("srv-11")).toBeInTheDocument();
  });

  it("paginates packages, tools and credentials with counts that match the strip", () => {
    open(fleetAgent(25));
    fireEvent.click(tab(/^Packages/));
    expect(screen.getByText("Page 1 of 3 (25 packages)")).toBeInTheDocument();
    expect(screen.getByText("pkg-1")).toBeInTheDocument();

    fireEvent.click(tab(/^Tools/));
    expect(screen.getByText("Page 1 of 5 (50 tools)")).toBeInTheDocument();

    fireEvent.click(tab(/^Credentials/));
    expect(screen.getByText("Page 1 of 3 (25 credentials)")).toBeInTheDocument();
    expect(screen.getByText("TOKEN_1")).toBeInTheDocument();
  });

  it("filters a long list and resets to the first page", () => {
    open(fleetAgent(25));
    fireEvent.click(tab(/^Tools/));
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter tools" }), { target: { value: "tool_25" } });
    expect(screen.getByText("tool_25_a")).toBeInTheDocument();
    expect(screen.getByText("tool_25_b")).toBeInTheDocument();
    expect(screen.queryByText("tool_1_a")).not.toBeInTheDocument();
  });

  it("never renders a credential value anywhere in the drawer", () => {
    open(fleetAgent(3));
    for (const label of [/^Overview/, /^Servers/, /^Packages/, /^Tools/, /^Credentials/, /^Provenance/]) {
      fireEvent.click(tab(label));
      expect(screen.getByRole("dialog")).not.toHaveTextContent("super-secret-value");
    }
    fireEvent.click(tab(/^Servers/));
    fireEvent.click(screen.getByRole("button", { name: /srv-01/ }));
    expect(screen.getByRole("dialog")).not.toHaveTextContent("super-secret-value");
  });

  it("shows provenance on its own tab and hides the tab when there is none", () => {
    open(fleetAgent(2));
    fireEvent.click(tab(/^Provenance/));
    expect(screen.getByText("Asset discovery provenance")).toBeInTheDocument();
  });

  it("omits the provenance tab for an agent with no provenance or envelope", () => {
    open({ ...fleetAgent(1), discovery_provenance: undefined } as Agent);
    expect(screen.queryByRole("tab", { name: /^Provenance/ })).not.toBeInTheDocument();
  });

  it("says so when a list tab is empty", () => {
    open({ ...fleetAgent(0), discovery_provenance: undefined } as Agent);
    fireEvent.click(tab(/^Servers/));
    expect(screen.getByText("No servers or manifests recorded for this agent.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Next" })).not.toBeInTheDocument();
  });
});
