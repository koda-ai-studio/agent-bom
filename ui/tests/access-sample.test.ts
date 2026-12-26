import { expect, it } from "vitest";
import { sampleMatches } from "@/components/access-sample";
import type { TraceGraph } from "@/lib/access-investigation";

const node = { id: "app", label: "Application", entity_type: "agent" };
const edge = { source_scan_id: "s", evidence: { simulated: true } };
const sample = {
  scan_id: "s", created_at: "2026-10-19T02:00:00Z", nodes: [node], edges: [edge],
} as unknown as TraceGraph;

it("accepts only the selected sample snapshot", () => {
  expect(sampleMatches(sample, null)).toBe(true);
  expect(sampleMatches(sample, "s")).toBe(true);
  expect(sampleMatches(sample, "other")).toBe(false);
});

it.each([
  { nodes: [null] }, { nodes: [{ ...node, entity_type: null }] }, { edges: [null] },
  { nodes: Array(97).fill(node) }, { edges: Array(193).fill(edge) },
  { created_at: "unknown" }, { edges: [{ ...edge, source_scan_id: "other" }] },
  { edges: [{ ...edge, evidence: { simulated: false } }] },
])("rejects incomplete, oversized or mixed recordings %#", (patch) => {
  expect(sampleMatches({ ...sample, ...patch } as TraceGraph, null)).toBe(false);
});
