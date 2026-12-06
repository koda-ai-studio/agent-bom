import { describe, expect, it, vi } from "vitest";
import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { FRAME_CELLS, frameExpandedFindings } from "@/lib/graph-finding-frame";

type FlowNode = Node<LineageNodeData>;
const asset = (id: string, x: number, y: number, count: number): FlowNode => ({ id, position: { x, y }, data: { label: id, nodeType: "package", readingFindings: { count, expanded: true, toggle: () => {} } } });
const finding = (id: string, owner: string, severity = "high"): FlowNode => ({ id, position: { x: 600, y: 0 }, data: { label: id, nodeType: "vulnerability", severity, readingOwner: owner } });
const link = (source: string, target: string): Edge => ({ id: `${source}->${target}`, source, target, data: { relationship: "vulnerable_to" } });

describe("framed finding expansion", () => {
  it("packs an owner's findings into a bounded grid right of the map, joined by one link", () => {
    const findings = Array.from({ length: 24 }, (_, index) => finding(`cve-${String(index).padStart(2, "0")}`, "axios", index === 23 ? "critical" : "high"));
    const nodes = [asset("server", 0, 0, 29), asset("axios", 300, 0, 24), ...findings];
    const collapse = vi.fn();
    const result = frameExpandedFindings(nodes, findings.map(item => link("axios", item.id)), new Set(["axios"]), collapse);
    const frame = result.nodes.find(node => node.type === "findingFrameNode")!;
    expect(frame.data.findingFrame).toMatchObject({ count: 24, shown: FRAME_CELLS });
    expect(frame.position.x).toBeGreaterThan(300);
    const shown = result.nodes.filter(node => node.data.nodeType === "vulnerability" && !node.hidden);
    expect(shown).toHaveLength(FRAME_CELLS);
    // The most severe finding is never the one left out.
    expect(shown.map(node => node.id)).toContain("cve-23");
    expect(new Set(shown.map(node => node.position.x)).size).toBe(3);
    expect(new Set(shown.map(node => node.position.y)).size).toBe(3);
    for (const node of shown) {
      expect(node.position.x).toBeGreaterThanOrEqual(frame.position.x);
      expect(node.position.y).toBeGreaterThanOrEqual(frame.position.y);
    }
    expect(result.edges.filter(edge => !edge.hidden).map(edge => [edge.source, edge.target])).toEqual([["axios", frame.id]]);
    frame.data.findingFrame!.collapse!();
    expect(collapse).toHaveBeenCalledWith("axios");
  });

  it("stacks frames of neighbouring owners without overlap", () => {
    const a = Array.from({ length: 9 }, (_, index) => finding(`a-${index}`, "axios"));
    const b = Array.from({ length: 4 }, (_, index) => finding(`b-${index}`, "lodash"));
    const result = frameExpandedFindings([asset("axios", 300, 0, 9), asset("lodash", 300, 120, 4), ...a, ...b], [], new Set(["axios", "lodash"]), () => {});
    const [first, second] = result.nodes.filter(node => node.type === "findingFrameNode");
    expect(second!.position.y).toBeGreaterThanOrEqual(first!.position.y + first!.data.findingFrame!.height);
  });

  it("leaves a collapsed owner and a single finding as they are", () => {
    const nodes = [asset("axios", 300, 0, 2), finding("one", "axios"), finding("two", "axios"), asset("lodash", 300, 200, 1), finding("solo", "lodash")];
    expect(frameExpandedFindings(nodes, [], new Set(), () => {}).nodes).toBe(nodes);
    expect(frameExpandedFindings(nodes, [], new Set(["lodash"]), () => {}).nodes).toBe(nodes);
  });
});

describe("a frame without a group to fold into", () => {
  it("offers no collapse control", () => {
    const nodes = [asset("axios", 300, 0, 2), finding("one", "axios"), finding("two", "axios")];
    const frame = frameExpandedFindings(nodes, [], new Set(["axios"]), () => {}, new Set()).nodes.find(node => node.type === "findingFrameNode")!;
    expect(frame.data.findingFrame!.collapse).toBeUndefined();
  });
});

describe("a frame's View all", () => {
  it("opens its owner's findings list once drill-downs are attached", async () => {
    const { withFindingDrilldowns } = await import("@/lib/graph-finding-disclosure");
    const nodes = [asset("axios", 300, 0, 20), ...Array.from({ length: 12 }, (_, index) => finding(`c-${index}`, "axios"))];
    const framed = frameExpandedFindings(nodes, [], new Set(["axios"]), () => {}).nodes;
    const inspected: string[] = [];
    const drilled = withFindingDrilldowns(framed, () => {}, node => inspected.push(node.id));
    drilled.find(node => node.type === "findingFrameNode")!.data.findingFrame!.viewAll!();
    expect(inspected).toEqual(["axios"]);
  });
});
