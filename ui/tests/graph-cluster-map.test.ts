import { createExpandedGraphFilters, createIdentityGraphFilters } from "@/components/lineage-filter";
import { describe, expect, it } from "vitest";

import { clusterMapLayout, columnsPerBand, displayBundles, frameId, overviewBundles, routeCards } from "@/lib/graph-cluster-layout";
import {
  CLUSTER_MAP_ELEMENT_BUDGET,
  INITIAL_CLUSTER_MAP_STATE,
  bundleLabel,
  bundleTitle,
  clusterMapEligible,
  clusterMapParams,
  pageCluster,
  severityWords,
  toggleClusterExpanded,
  type ClusterMapEdge,
  type ClusterMapNode,
} from "@/lib/graph-cluster-map";
import { LABEL_CARD_GAP, LABEL_GAP, boxesIntersect, labelDistance, orderLanes, pathCrossesBox, roundedPath, routeBundles, type Box } from "@/lib/graph-cluster-routes";
import { clusterViewport, toElements } from "@/components/graph-cluster-map";

const cluster = (key: string, tier: number, extra: Partial<ClusterMapNode> = {}): ClusterMapNode => ({
  id: `@group:${key}`, kind: "cluster", cluster_key: key, label: key, tier, member_count: 3, worst_severity: "none", risky: false, expanded: false, ...extra,
});
const member = (id: string, clusterKey: string, tier: number): ClusterMapNode => ({ id, kind: "member", cluster_id: `@group:${clusterKey}`, label: id, tier, severity: "none" });
const more = (clusterKey: string, tier: number, count: number): ClusterMapNode => ({ id: `@more:${clusterKey}`, kind: "more", cluster_id: `@group:${clusterKey}`, label: `+${count} more`, tier, count });
const edge = (source: string, target: string, count: number, rels: Array<[string, number]> = [["depends_on", count]]): ClusterMapEdge => ({
  id: `${source}->${target}`, source, target, count, risky: false, on_attack_path: false, relationships: rels.map(([relationship, n]) => ({ relationship, count: n })),
});

describe("bundled edge labels and card copy", () => {
  it("names the relationship and the exact count", () => {
    expect(bundleLabel(edge("a", "b", 38))).toBe("Depends On ×38");
    expect(bundleLabel(edge("a", "b", 40, [["depends_on", 30], ["uses", 8], ["contains", 2]]))).toBe("Depends On ×30 +2 more");
    expect(bundleTitle(edge("a", "b", 40, [["depends_on", 30], ["uses", 10]]))).toBe("40 relationships: Depends On ×30, Uses ×10");
  });

  it("states the worst severity as 'Worst: <word>'", () => {
    expect(severityWords({ worst_severity: "critical" })).toBe("Worst: critical");
    expect(severityWords({ worst_severity: "none" })).toBe("No critical or high findings");
  });
});

describe("expand, collapse and page state", () => {
  it("expanding adds the group, collapsing removes it and forgets its page", () => {
    const opened = toggleClusterExpanded(INITIAL_CLUSTER_MAP_STATE, "@group:package:npm");
    expect(opened.expanded).toEqual(["@group:package:npm"]);
    const paged = pageCluster(opened, "@group:package:npm", 8);
    expect(clusterMapParams("scan-1", paged).toString()).toBe("scan_id=scan-1&expand=%40group%3Apackage%3Anpm&page=8%3A%40group%3Apackage%3Anpm&member_limit=8");
    const closed = toggleClusterExpanded(paged, "@group:package:npm");
    expect(closed.expanded).toEqual([]);
    expect(closed.pages).toEqual({});
    expect(clusterMapParams(undefined, closed).toString()).toBe("member_limit=8");
  });

  it("collapsing the group a search opened clears the focus", () => {
    const focused = { ...INITIAL_CLUSTER_MAP_STATE, focus: "pkg:1" };
    expect(toggleClusterExpanded(focused, "@group:package:npm", "@group:package:npm").focus).toBeNull();
    expect(clusterMapParams(undefined, { ...focused, riskyOnly: true }).toString()).toBe("risky_only=true&focus=pkg%3A1&member_limit=8");
  });
});

describe("when the grouped map leads", () => {
  it("leads the full map only when the ungrouped map would exceed one frame's budget", () => {
    const base = { filters: createExpandedGraphFilters(), hasScan: true, groupingOff: false, unavailable: false, focusedSurface: false, scopeNavigation: false, previewing: false, elements: 242, webgl: false };
    expect(clusterMapEligible(base)).toBe(true);
    const full = base.filters;
    const withoutPackages = { ...full, layers: { ...full.layers, package: false } };
    for (const filters of [
      withoutPackages, createIdentityGraphFilters(), { ...full, severity: "high" }, { ...full, agentName: "etl" },
      { ...full, vulnOnly: true }, { ...full, findingKind: "iac" }, { ...full, runtimeMode: "dynamic" },
      { ...full, relationshipScope: "runtime" },
    ] as const) {
      expect(clusterMapEligible({ ...base, filters })).toBe(false);
      expect(clusterMapEligible({ ...base, filters, webgl: true })).toBe(false);
    }
    expect(clusterMapEligible({ ...base, filters: { ...withoutPackages, layers: full.layers } })).toBe(true);
    expect(clusterMapEligible({ ...base, elements: CLUSTER_MAP_ELEMENT_BUDGET })).toBe(false);
    expect(clusterMapEligible({ ...base, elements: 10, webgl: true })).toBe(true);
    for (const key of ["groupingOff", "unavailable", "focusedSurface", "scopeNavigation", "previewing"] as const) expect(clusterMapEligible({ ...base, [key]: true })).toBe(false);
    expect(clusterMapEligible({ ...base, hasScan: false })).toBe(false);
  });
});

/** A dense estate: every tier present, several groups per tier, bundles forwards, backwards, within a column and skipping columns. */
function denseView() {
  const tiers = [[0, ["type:provider", "type:account"]], [1, ["type:agent", "type:model", "type:application"]], [2, ["type:server", "type:tool"]],
    [3, ["package:npm", "package:pypi"]], [4, ["finding:critical", "finding:high", "finding:medium"]], [5, ["type:credential", "type:role"]],
    [6, ["cloud_resource:instance", "type:data_store"]]] as const;
  const nodes: ClusterMapNode[] = tiers.flatMap(([tier, keys]) => keys.map(key => cluster(key, tier, { risky: key.includes("critical") })));
  const ids = nodes.map(node => node.id);
  const edges: ClusterMapEdge[] = [];
  ids.forEach((source, i) => ids.forEach((target, j) => {
    if (i !== j && (i * 7 + j * 3) % 5 === 0) edges.push({ ...edge(source, target, 1 + ((i + j) % 9) * 37, [["affects", 1 + ((i + j) % 9) * 37]]), on_attack_path: (i + j) % 7 === 0 });
  }));
  return { nodes, edges };
}

function routed(view: { nodes: ClusterMapNode[]; edges: ClusterMapEdge[] }, narrow: boolean, active: string | null = null, overview = false, width?: number) {
  const layout = clusterMapLayout(view, { narrow, ...(width ? { width } : {}) });
  const cards = routeCards(layout, active);
  const all = displayBundles(view, active);
  const bundles = overview ? overviewBundles(all, cards, { showAll: false, focusIds: [] }).shown : all;
  const routes = routeBundles(cards, bundles.map(b => ({ id: b.id, source: b.source, target: b.target, label: b.count > 1 ? bundleLabel(b) : null })), [...layout.cards, ...layout.frames], layout.bands);
  return { layout, bundles, routes, all };
}

describe("one reading direction", () => {
  it("draws one column per tier in the order of reach, left to right", () => {
    const { layout } = routed(denseView(), false, null, false, 5000);
    const xByTier = new Map<number, number>();
    for (const card of layout.cards) xByTier.set(card.node.tier, card.x);
    const tiers = [...xByTier.keys()].sort((a, b) => a - b);
    for (let i = 1; i < tiers.length; i++) expect(xByTier.get(tiers[i]!)!).toBeGreaterThan(xByTier.get(tiers[i - 1]!)!);
    expect(new Set(layout.cards.map(card => card.column)).size).toBe(tiers.length);
  });

  it("routes every bundle left to right; a backward relationship keeps the route and moves the arrow", () => {
    const { routes, layout } = routed(denseView(), false, null, false, 5000);
    const cards = new Map(layout.cards.map(card => [card.node.id, card]));
    for (const route of routes) {
      const first = route.points[0]!, last = route.points.at(-1)!;
      expect(last.x).toBeGreaterThanOrEqual(first.x - 1e-6);
      for (let i = 0; i + 1 < route.points.length; i++) {
        const p = route.points[i]!, q = route.points[i + 1]!;
        expect(p.x === q.x || p.y === q.y).toBe(true);
      }
    }
    const backward = routes.find(route => route.id === "@group:finding:critical->@group:package:npm" || route.reversed);
    expect(backward?.reversed).toBe(true);
    expect(cards.size).toBeGreaterThan(0);
  });

  it("never routes a bundle through a card, wide or on a phone", () => {
    for (const narrow of [false, true]) {
      const { routes, layout } = routed(denseView(), narrow);
      expect(routes.length).toBeGreaterThan(10);
      const boxes = new Map(layout.cards.map(card => [card.node.id, card]));
      for (const route of routes) {
        const [source, target] = route.id.split("->");
        for (const card of layout.cards) {
          if (card.node.id === source || card.node.id === target) continue;
          expect(pathCrossesBox(route.points, card), `${route.id} through ${card.node.id}`).toBe(false);
        }
        expect(boxes.has(source!) && boxes.has(target!)).toBe(true);
      }
    }
  });

  it("shares one lane per source card in the gap after it", () => {
    const { routes } = routed(denseView(), false);
    const lanes = new Map<string, Set<number>>();
    for (const route of routes) {
      const from = route.reversed ? route.id.split("->")[1]! : route.id.split("->")[0]!;
      lanes.set(from, new Set([...(lanes.get(from) ?? []), route.points[1]!.x]));
    }
    for (const xs of lanes.values()) expect(xs.size).toBeLessThanOrEqual(2);
  });
});

describe("collision-free labels", () => {
  it("keeps the outer lane free of labels that would extend past the map", () => {
    const cards = [0, 1].map(i => ({ id: String(i), column: 0, slot: 0, band: 0, x: 0, y: i * 110, width: 216, height: 60 }));
    const [route] = routeBundles(cards, [{ id: "r", source: "0", target: "1", label: "Contains ×172 +1 more" }]);
    expect(route!.label?.text).toBe("Contains ×172 +1 more");
    expect(route!.label?.placed).toBe(false);
  });

  it("no two visible labels intersect, and no visible label intersects a card", () => {
    for (const narrow of [false, true]) {
      const { routes, layout } = routed(denseView(), narrow);
      const shown = routes.flatMap(route => route.label?.placed ? [route.label] : []);
      expect(shown.length).toBeGreaterThan(0);
      for (let i = 0; i < shown.length; i++) {
        for (let j = i + 1; j < shown.length; j++) expect(boxesIntersect(shown[i]!, shown[j]!)).toBe(false);
        for (const card of [...layout.cards, ...layout.frames] as Box[]) expect(boxesIntersect(shown[i]!, card)).toBe(false);
      }
    }
  });

  it("keeps visible labels apart from each other and from cards instead of bunching them", () => {
    for (const narrow of [false, true]) for (const width of [900, 1440]) {
      const { routes, layout } = routed(denseView(), narrow, null, true, width);
      const shown = routes.flatMap(route => route.label?.placed ? [route.label] : []);
      expect(shown.length).toBeGreaterThan(0);
      for (let i = 0; i < shown.length; i++) {
        for (let j = i + 1; j < shown.length; j++) expect(boxesIntersect(shown[i]!, shown[j]!, LABEL_GAP / 2), `${shown[i]!.text} / ${shown[j]!.text}`).toBe(false);
        for (const card of [...layout.cards, ...layout.frames] as Box[]) expect(boxesIntersect(shown[i]!, card, LABEL_CARD_GAP), shown[i]!.text).toBe(false);
      }
    }
  });

  it("frames every visible label inside the map's fitted bounds, so none is cut at the canvas edge", () => {
    for (const narrow of [false, true]) {
      const { nodes, edges, bounds } = toElements({ ...denseView(), tiers: [], clusters: [], focus: null } as never, narrow, () => undefined, { width: narrow ? 360 : 1440 });
      expect(nodes.length).toBeGreaterThan(0);
      for (const edge of edges) {
        const label = edge.data!.route.label;
        if (!label?.placed) continue;
        expect(label.x, label.text).toBeGreaterThanOrEqual(bounds.x);
        expect(label.y, label.text).toBeGreaterThanOrEqual(bounds.y);
        expect(label.x + label.width, label.text).toBeLessThanOrEqual(bounds.x + bounds.width);
        expect(label.y + label.height, label.text).toBeLessThanOrEqual(bounds.y + bounds.height);
      }
    }
  });

  it("never draws a label for a single relationship; it stays for hover", () => {
    const view = { nodes: [cluster("type:agent", 1), cluster("type:server", 2)], edges: [edge("@group:type:agent", "@group:type:server", 1)] };
    const { routes } = routed(view, false);
    expect(routes[0]!.label).toBeNull();
  });

  it("draws rounded right-angle corners", () => {
    expect(roundedPath([{ x: 0, y: 0 }, { x: 40, y: 0 }, { x: 40, y: 40 }])).toBe("M 0 0 L 32 0 Q 40 0 40 8 L 40 40");
  });
});

describe("expanded groups", () => {
  const view = {
    nodes: [
      cluster("type:server", 2),
      cluster("package:npm", 3, { expanded: true, shown_member_count: 2 }),
      member("pkg:1", "package:npm", 3),
      member("pkg:2", "package:npm", 3),
      more("package:npm", 3, 5),
    ],
    edges: [edge("@group:type:server", "pkg:1", 1), edge("@group:type:server", "pkg:2", 1), edge("@group:type:server", "@more:package:npm", 5)],
  };

  it("draws one bundle to the group's frame carrying the whole count", () => {
    const { bundles, layout, routes } = routed(view, false);
    expect(bundles).toEqual([{ id: `@group:type:server->${frameId("@group:package:npm")}`, source: "@group:type:server", target: frameId("@group:package:npm"), count: 7, relationships: [{ relationship: "depends_on", count: 7 }], member: false, path: false }]);
    expect(layout.frames).toHaveLength(1);
    const frame = layout.frames[0]!;
    for (const card of layout.cards.filter(item => item.node.cluster_id === "@group:package:npm" || item.node.id === "@group:package:npm")) {
      expect(card.x >= frame.x && card.y >= frame.y && card.x + card.width <= frame.x + frame.width && card.y + card.height <= frame.y + frame.height).toBe(true);
    }
    expect(routes).toHaveLength(1);
  });

  it("shows a pointed-at member's own links and takes them out of the frame's count", () => {
    const bundles = displayBundles(view, "pkg:2");
    const total = bundles.reduce((sum, bundle) => sum + bundle.count, 0);
    expect(total).toBe(7);
    expect(bundles.find(bundle => bundle.target === "pkg:2")).toMatchObject({ count: 1, member: true });
    expect(bundles.find(bundle => bundle.target === frameId("@group:package:npm"))!.count).toBe(6);
  });
});

describe("the overview", () => {
  it("draws a bundle between two groups of one column, such as Framework agents and Frameworks", () => {
    const nodes = [cluster("type:agent", 1), cluster("agent:framework", 1), cluster("type:framework", 1), cluster("type:tool", 2), cluster("package:pypi", 3)];
    const edges = [
      edge("@group:agent:framework", "@group:type:framework", 2, [["uses_framework", 2]]),
      edge("@group:agent:framework", "@group:type:tool", 3, [["provides_tool", 3]]),
      edge("@group:type:framework", "@group:package:pypi", 1),
    ];
    for (const narrow of [false, true]) {
      const { routes } = routed({ nodes, edges }, narrow, null, true);
      const drawn = new Set(routes.map(route => route.id));
      expect(drawn.has("@group:agent:framework->@group:type:framework")).toBe(true);
      expect(drawn.has("@group:agent:framework->@group:type:tool")).toBe(true);
    }
  });

  it("draws only bundles within one column, between adjacent columns or on an attack path, and counts the rest", () => {
    for (const narrow of [false, true]) {
      const { routes, all, layout } = routed(denseView(), narrow, null, true);
      const column = new Map(layout.cards.map(card => [card.node.id, card.column]));
      const byId = new Map(all.map(bundle => [bundle.id, bundle]));
      expect(routes.length).toBeGreaterThan(0);
      for (const route of routes) {
        const bundle = byId.get(route.id)!;
        expect(Math.abs(column.get(bundle.source)! - column.get(bundle.target)!) <= 1 || bundle.path, route.id).toBe(true);
      }
      expect(routes.length).toBeLessThan(all.length);
    }
  });

  it("reveals a pointed-at group's hidden links, and every link with 'Show all links'", () => {
    const { layout, all } = routed(denseView(), false);
    const cards = routeCards(layout, null);
    const hidden = overviewBundles(all, cards, { showAll: false, focusIds: [] }).hidden;
    expect(hidden.length).toBeGreaterThan(0);
    const focus = hidden[0]!.source;
    const revealed = overviewBundles(all, cards, { showAll: false, focusIds: [focus] });
    expect(revealed.shown.some(bundle => bundle.id === hidden[0]!.id)).toBe(true);
    expect(overviewBundles(all, cards, { showAll: true, focusIds: [] }).hidden).toEqual([]);
  });

  it("wraps columns into bands that fit the canvas width, keeping tier order", () => {
    const view = denseView();
    for (const width of [700, 1200, 2400]) {
      const { layout } = routed(view, false, null, true, width);
      const right = Math.max(...layout.cards.map(card => card.x + card.width));
      const columns = new Set(layout.cards.map(card => card.column)).size;
      expect(right).toBeLessThanOrEqual(Math.max(width, 204));
      expect(new Set(layout.cards.map(card => card.band)).size).toBe(Math.ceil(columns / columnsPerBand(columns, width)));
      const sorted = [...layout.cards].sort((a, b) => a.band - b.band || a.slot - b.slot);
      for (let i = 1; i < sorted.length; i++) expect(sorted[i]!.column).toBeGreaterThanOrEqual(sorted[i - 1]!.column);
      for (let i = 0; i + 1 < layout.bands.length; i++) expect(layout.bands[i]!.bottom).toBeLessThan(layout.bands[i + 1]!.top);
    }
  });

  it("keeps every visible label on a straight run of its own route", () => {
    for (const narrow of [false, true]) for (const overview of [false, true]) {
      const { routes } = routed(denseView(), narrow, null, overview, 900);
      for (const route of routes) if (route.label?.placed) expect(labelDistance(route.label, route.points), route.id).toBeLessThanOrEqual(8);
    }
  });

  it("never routes through a card when columns wrap into bands", () => {
    const { routes, layout } = routed(denseView(), false, null, false, 700);
    expect(layout.bands.length).toBeGreaterThan(1);
    for (const route of routes) {
      const [source, target] = route.id.split("->");
      for (const card of layout.cards) if (card.node.id !== source && card.node.id !== target) expect(pathCrossesBox(route.points, card), `${route.id} through ${card.node.id}`).toBe(false);
    }
  });
});

describe("lane order", () => {
  it("places lanes so that stubs cross as few runs as possible", () => {
    // Both run downwards: the lane that starts higher goes outside (right), so neither stub crosses the other's run.
    expect(orderLanes([{ key: "high", fromLeft: [0], toRight: [200] }, { key: "low", fromLeft: [100], toRight: [300] }])).toEqual(["low", "high"]);
    // Both run upwards: the lane that starts lower goes outside.
    expect(orderLanes([{ key: "a", fromLeft: [300], toRight: [100] }, { key: "b", fromLeft: [200], toRight: [0] }])).toEqual(["b", "a"]);
  });
});

it("keeps both outside columns in view when an off-center group expands", () => {
  const bounds = { x: -22, y: 0, width: 1148, height: 1350 };
  const camera = clusterViewport(bounds, 1118, 646, false, { position: { x: 592, y: 0 }, height: 554 });
  expect(bounds.x * camera.zoom + camera.x).toBeGreaterThanOrEqual(7);
  expect((bounds.x + bounds.width) * camera.zoom + camera.x).toBeLessThanOrEqual(1127);
  expect(camera.y).toBeGreaterThanOrEqual(12);
  expect(camera.zoom).toBeGreaterThanOrEqual(11 / 12);
});
