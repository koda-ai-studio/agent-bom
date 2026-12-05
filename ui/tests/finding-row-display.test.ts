import { beforeEach, describe, expect, it } from "vitest";

import { findingsToCsv, findingExportRecords } from "@/lib/finding-export";
import { groupFindingsOnPage, readFindingGrouping, writeFindingGrouping } from "@/lib/finding-grouping";
import { findingReachSummary, findingRowTitle } from "@/lib/finding-row-display";
import type { EnrichedVuln } from "@/lib/findings-view";

function row(overrides: Partial<EnrichedVuln> = {}): EnrichedVuln {
  return {
    id: "CVE-2025-0001", severity: "high", packages: ["requests"], current_version: "2.0", agents: [],
    sources: [], affected_servers: [], exposed_credentials: [], reachable_tools: [], references: [],
    advisory_sources: [], remediation_items: [],
    ...overrides,
  } as EnrichedVuln;
}

describe("findingRowTitle", () => {
  it("leads with the summary and keeps the advisory id as the secondary line", () => {
    expect(findingRowTitle(row({ summary: "Request smuggling in the HTTP adapter" }))).toEqual({
      title: "Request smuggling in the HTTP adapter",
      advisoryId: "CVE-2025-0001",
    });
  });

  it("uses only the first line of a multi-line description", () => {
    expect(findingRowTitle(row({ description: "  Heap overflow in decoder.\nLong body text" })).title).toBe("Heap overflow in decoder.");
  });

  it("names a vulnerable package plainly when no summary exists, never '<pkg>: CVE'", () => {
    expect(findingRowTitle(row({ packages: ["langchain"], current_version: "0.0.150", finding_type: "CVE" }))).toEqual({
      title: "Vulnerable package: langchain 0.0.150",
      advisoryId: "CVE-2025-0001",
    });
    expect(findingRowTitle(row({ packages: ["langchain@0.0.150"], current_version: "0.0.150", finding_type: "vulnerability" })).title)
      .toBe("Vulnerable package: langchain 0.0.150");
    expect(findingRowTitle(row({ finding_type: "CVE" })).title).not.toMatch(/: CVE$/);
  });

  it("uses a descriptive non-advisory id as the title instead of '<pkg>: <type>'", () => {
    const id = "Write-capable tool returned regulated data to a model context: attach_document";
    expect(findingRowTitle(row({ id, packages: ["attach_document"], finding_type: "EXFILTRATION" }))).toEqual({ title: id, advisoryId: null });
  });

  it("falls back to '<package>: <type>' for an opaque id with no summary", () => {
    expect(findingRowTitle(row({ id: "f-91c2", packages: ["bucket-7"], current_version: undefined, finding_type: "CIS_FAIL" })).title).toBe("bucket-7: CIS fail");
  });

  it("never invents text: falls back to the bare id and drops the duplicate secondary line", () => {
    expect(findingRowTitle(row({ packages: [], finding_type: "CVE" }))).toEqual({ title: "CVE-2025-0001", advisoryId: null });
    expect(findingRowTitle(row({ summary: "CVE-2025-0001", packages: [] }))).toEqual({ title: "CVE-2025-0001", advisoryId: null });
    expect(findingRowTitle(row({ packages: ["asset"], finding_type: "MISCONFIGURATION" })).advisoryId).toBeNull();
  });
});

describe("findingReachSummary", () => {
  it("is empty when the row carries no agents or credentials", () => {
    expect(findingReachSummary(row())).toBeNull();
  });

  it("counts agents and credentials compactly with the full list in the title", () => {
    const summary = findingReachSummary(row({ agents: ["claude-desktop", "cursor"], exposed_credentials: ["OPENAI_API_KEY"] }));
    expect(summary?.label).toBe("2 agents · 1 credential");
    expect(summary?.title).toContain("claude-desktop");
    expect(summary?.title).toContain("cursor");
    expect(summary?.title).toContain("OPENAI_API_KEY");
  });

  it("de-duplicates repeated names", () => {
    expect(findingReachSummary(row({ agents: ["a", "a"], exposed_credentials: [] }))?.label).toBe("1 agent");
  });
});

describe("groupFindingsOnPage", () => {
  const rows = [
    row({ id: "A", finding_id: "1", severity: "low", packages: ["left-pad"], current_version: "1.0", agents: ["agent-b"] }),
    row({ id: "B", finding_id: "2", severity: "critical", packages: ["requests"], agents: ["agent-a", "agent-b"] }),
    row({ id: "C", finding_id: "3", severity: "high", packages: ["requests"], agents: [] }),
  ];

  it("groups by asset with severity counts, worst group first", () => {
    const groups = groupFindingsOnPage(rows, "asset");
    expect(groups.map((group) => group.label)).toEqual(["requests@2.0", "left-pad@1.0"]);
    expect(groups[0]?.rows.map((item) => item.id)).toEqual(["B", "C"]);
    expect(groups[0]?.severity).toMatchObject({ critical: 1, high: 1 });
  });

  it("lists a finding under every agent it affects and names rows without one", () => {
    const groups = groupFindingsOnPage(rows, "agent");
    const byKey = Object.fromEntries(groups.map((group) => [group.key, group.rows.map((item) => item.id)]));
    expect(byKey["agent-a"]).toEqual(["B"]);
    expect(byKey["agent-b"]).toEqual(["A", "B"]);
    expect(groups.find((group) => group.rows.some((item) => item.id === "C"))?.label).toBe("No agent linked");
  });

  it("returns one group for 'none'", () => {
    expect(groupFindingsOnPage(rows, "none")).toHaveLength(1);
  });
});

describe("finding grouping preference", () => {
  beforeEach(() => localStorage.clear());

  it("persists per profile and rejects unknown values", () => {
    expect(readFindingGrouping("all")).toBe("none");
    writeFindingGrouping("agent", "all");
    expect(readFindingGrouping("all")).toBe("agent");
    expect(readFindingGrouping("vulnerabilities")).toBe("none");
    localStorage.setItem("agent-bom:findings-grouping:v1", JSON.stringify({ version: 1, grouping: "everything" }));
    expect(readFindingGrouping("all")).toBe("none");
  });
});

describe("finding export", () => {
  it("exports only loaded row data and neutralizes spreadsheet formulas", () => {
    const records = findingExportRecords([row({ summary: "=HYPERLINK(\"x\")", agents: ["a"], exposed_credentials: ["K"], is_kev: true })]);
    expect(records[0]).toMatchObject({ id: "CVE-2025-0001", severity: "high", package: "requests", version: "2.0", agents: "a", credentials: "K", kev: true });
    const csv = findingsToCsv(records);
    const [header, line] = csv.trim().split("\n");
    expect(header).toContain("\"id\"");
    expect(line).toContain("\"'=HYPERLINK(\"\"x\"\")\"");
  });
});
