import { describe, expect, it } from "vitest";

import { createFocusedGraphFilters } from "@/components/lineage-filter";
import { EntityType, RelationshipType, type UnifiedGraphData, type UnifiedNode } from "@/lib/graph-schema";
import { attributeRollups } from "@/lib/graph-rollup-edges";
import { buildUnifiedFlowGraph } from "@/lib/unified-graph-flow";

const at = "2026-06-01T00:00:00Z";

function node(id: string, entityType: EntityType): UnifiedNode {
  return {
    id, entity_type: entityType, label: id, category_uid: 0, class_uid: 0, type_uid: 0, status: "active",
    risk_score: 0, severity: "high", severity_id: 0, first_seen: at, last_seen: at, attributes: {},
    compliance_tags: [], data_sources: [], dimensions: {},
  };
}

function edge(source: string, target: string, relationship: RelationshipType, evidence: Record<string, unknown> = {}): UnifiedGraphData["edges"][number] {
  return { id: `${source}->${target}:${relationship}`, source, target, relationship, direction: "directed",
    weight: 1, traversable: true, first_seen: at, last_seen: at, evidence, activity_id: 1 };
}

const rollup = { tier: "derived", derived_via: ["pkg:lodash"] };

describe("server finding rollups", () => {
  const server = edge("server", "vuln:CVE-1", RelationshipType.VULNERABLE_TO, rollup);
  const pkg = edge("pkg:lodash", "vuln:CVE-1", RelationshipType.VULNERABLE_TO);
  const all = new Set(["server", "pkg:lodash", "vuln:CVE-1"]);

  it("drops the rollup while the package's own edge is drawn", () => {
    expect(attributeRollups([server, pkg], all)).toEqual([pkg]);
  });

  it("draws a rollup loaded alone from the package it names", () => {
    const [moved] = attributeRollups([server], all);
    expect(moved).toMatchObject({ source: "pkg:lodash", target: "vuln:CVE-1", relationship: "vulnerable_to", evidence: { derived_via: ["pkg:lodash"], rollup_of: "server" } });
    expect(moved!.id).not.toBe(server.id);
  });

  it("keeps the server's link when the package is not drawn or no package is named", () => {
    expect(attributeRollups([server], new Set(["server", "vuln:CVE-1"]))).toEqual([server]);
    // A name-only match has no package edge and is the server's own finding.
    const own = edge("server", "vuln:CVE-1", RelationshipType.VULNERABLE_TO);
    expect(attributeRollups([own, pkg], all)).toEqual([own, pkg]);
  });

  it("draws a package's finding once, from the package, on the canvas", () => {
    const graph = {
      scan_id: "s", tenant_id: "default", created_at: at, attack_paths: [], interaction_risks: [],
      nodes: [node("server", EntityType.SERVER), node("pkg:lodash", EntityType.PACKAGE), node("vuln:CVE-1", EntityType.VULNERABILITY)],
      edges: [edge("server", "pkg:lodash", RelationshipType.DEPENDS_ON), server],
    } as unknown as UnifiedGraphData;
    const filters = createFocusedGraphFilters();
    const layers = { ...filters, layers: Object.fromEntries(Object.keys(filters.layers).map(key => [key, true])) as typeof filters.layers };
    expect(buildUnifiedFlowGraph(graph, layers).edges.filter(item => item.target === "vuln:CVE-1").map(item => item.source)).toEqual(["pkg:lodash"]);
    const withoutPackages = buildUnifiedFlowGraph(graph, { ...layers, layers: { ...layers.layers, package: false } });
    expect(withoutPackages.edges.filter(item => item.target === "vuln:CVE-1").map(item => item.source)).toEqual(["server"]);
  });
});
