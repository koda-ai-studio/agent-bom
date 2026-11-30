import { describe, expect, it } from "vitest";
import { graphNodeKindLine } from "@/lib/graph-mcp-caption";
import type { LineageNodeData } from "@/components/lineage-nodes";

const agent = (label: string, extra: Partial<LineageNodeData> = {}) => ({ label, nodeType: "agent", agentType: "claude-desktop", ...extra }) as LineageNodeData;

describe("graphNodeKindLine", () => {
  it("names the kind when the client type only repeats the agent's name", () => {
    expect(graphNodeKindLine(agent("Claude Desktop"), "Claude Desktop", undefined, false)).toBe("Agent");
    expect(graphNodeKindLine(agent("Claude Desktop", { readingLabel: "Claude Desktop" }), "Claude Desktop", undefined, false)).toBe("Agent");
  });

  it("keeps a client type that adds information", () => {
    expect(graphNodeKindLine(agent("Release helper"), "Release helper", undefined, false)).toBe("Claude Desktop");
  });

  it("keeps caption metadata ahead of the generic kind", () => {
    expect(graphNodeKindLine(agent("Release helper"), "Release helper", "IDE", false)).toBe("IDE");
  });
});
