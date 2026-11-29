import { beforeEach, describe, expect, it, vi } from "vitest";

const listGraphAgents = vi.fn();
vi.mock("@/lib/api", () => ({ api: { listGraphAgents: (...args: unknown[]) => listGraphAgents(...args) } }));

import { resolveAgentFocusNode } from "@/lib/agent-focus-node";

const agent = (id: string, label: string) => ({ id, label, risk_score: 0, severity: "none", status: "active", data_sources: [], first_seen: "", last_seen: "" });

describe("agent focus resolves to one graph node for a server-side queue focus", () => {
  beforeEach(() => listGraphAgents.mockReset());

  it("resolves an inventory label to the agent node and asks only the selected snapshot", async () => {
    listGraphAgents.mockResolvedValue({ agents: [agent("agent:claims-triage-19", "claims-triage-19"), agent("agent:claims-triage-190", "claims-triage-190")] });
    await expect(resolveAgentFocusNode("claims-triage-19", "showcase")).resolves.toBe("agent:claims-triage-19");
    expect(listGraphAgents).toHaveBeenCalledWith({ query: "claims-triage-19", scanId: "showcase", limit: 25 });
  });

  it("resolves the display name the card shows", async () => {
    listGraphAgents.mockResolvedValue({ agents: [agent("agent:claims-triage-19", "claims-triage-19")] });
    await expect(resolveAgentFocusNode("Claims Triage 19", "")).resolves.toBe("agent:claims-triage-19");
  });

  it("leaves an ambiguous name to the client filter", async () => {
    listGraphAgents.mockResolvedValue({ agents: [agent("agent:a:dup", "dup"), agent("agent:b:dup", "dup")] });
    await expect(resolveAgentFocusNode("dup", "s")).resolves.toBeUndefined();
  });
});
