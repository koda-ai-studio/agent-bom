/**
 * Filter algebra — constraint propagation across the filter set.
 *
 * Today the graph filters (severity, layer, agent, runtime mode, depth,
 * relationships) are independent toggles. This module makes them
 * mutually-aware: when the operator picks a severity, the agent dropdown
 * shrinks to only agents that have at least one finding at that severity;
 * picking an agent narrows which severities and layers are reachable.
 *
 * Pure constraint propagation, deterministic, no I/O.
 *
 * Public surface:
 *   applyFilters(graph, filters)
 *     → { nodes, edges, validValues }
 *
 * Where `validValues` is the post-filter intersection of every OTHER
 * filter's possible options — i.e. the values that would still produce a
 * non-empty result if the user toggled them next.
 */

import type { LineageNodeType } from "@/components/lineage-nodes";
import type { FilterState } from "@/components/lineage-filter";
import {
  EntityType,
  RelationshipType,
  SEVERITY_RANK,
  type UnifiedEdge,
  type UnifiedNode,
} from "@/lib/graph-schema";
import type { UnifiedGraphResponse } from "@/lib/api-types";
import type { ChangeKind } from "@/lib/graph-utils";
import { lineageNodeTypeForEntity } from "@/lib/graph-entity-mapping";
import { GRAPH_URL_LAYERS } from "@/lib/graph-url-layers";

// ───────────────────────────────────────────────────────────────────────
// Public types
// ───────────────────────────────────────────────────────────────────────

export interface FilterValidValues {
  /** Severities present in nodes that pass every OTHER filter. */
  severities: Set<string>;
  /** Agent names that survive every OTHER filter. */
  agents: Set<string>;
  /** Entity kinds (LineageNodeType) reachable given the OTHER filters. */
  layers: Set<LineageNodeType>;
  /** Edge kinds present given the OTHER filters. */
  relationships: Set<RelationshipType | string>;
}

export interface AppliedFilterResult {
  nodes: UnifiedNode[];
  edges: UnifiedEdge[];
  validValues: FilterValidValues;
}

const RELATIONSHIP_SCOPE_MAP: Record<
  FilterState["relationshipScope"],
  Set<string> | null
> = {
  all: null,
  inventory: new Set<string>([
    RelationshipType.HOSTS,
    RelationshipType.HOSTED_ON,
    RelationshipType.USES,
    RelationshipType.DEPENDS_ON,
    RelationshipType.PROVIDES_TOOL,
    RelationshipType.EXPOSES_CRED,
    RelationshipType.REACHES_TOOL,
    RelationshipType.SERVES_MODEL,
    RelationshipType.CONTAINS,
    RelationshipType.USES_FRAMEWORK,
  ]),
  attack: new Set<string>([
    RelationshipType.AFFECTS,
    RelationshipType.VULNERABLE_TO,
    RelationshipType.EXPLOITABLE_VIA,
    RelationshipType.REMEDIATES,
    RelationshipType.TRIGGERS,
    RelationshipType.SHARES_SERVER,
    RelationshipType.SHARES_CRED,
    RelationshipType.LATERAL_PATH,
    RelationshipType.EXPLOITABLE_VIA,
    RelationshipType.EXPOSED_TO,
    RelationshipType.HAS_PERMISSION,
    RelationshipType.EXHIBITS_DRIFT,
  ]),
  runtime: new Set<string>([
    RelationshipType.INVOKED,
    RelationshipType.CALLED,
    RelationshipType.ACCESSED,
    RelationshipType.TRACE_STEP,
    RelationshipType.USED_CREDENTIAL,
    RelationshipType.DELEGATED_TO,
  ]),
  governance: new Set<string>([
    RelationshipType.MANAGES,
    RelationshipType.OWNS,
    RelationshipType.PART_OF,
    RelationshipType.MEMBER_OF,
    RelationshipType.ASSUMES,
    RelationshipType.TRUSTS,
    RelationshipType.ATTACHED,
    RelationshipType.INHERITS,
    RelationshipType.CAN_ACCESS,
    RelationshipType.CROSS_ACCOUNT_TRUST,
    RelationshipType.AUTHENTICATES_AS,
    RelationshipType.ROLE_BINDING,
    RelationshipType.SCOPED_TO,
    RelationshipType.GOVERNS,
    RelationshipType.EXHIBITS_DRIFT,
    RelationshipType.STORES,
    RelationshipType.HAS_PERMISSION,
  ]),
};

const RUNTIME_RELATIONSHIPS: Set<string> = new Set([
  RelationshipType.INVOKED,
  RelationshipType.CALLED,
  RelationshipType.ACCESSED,
  RelationshipType.TRACE_STEP,
  RelationshipType.USED_CREDENTIAL,
  RelationshipType.DELEGATED_TO,
]);

// ───────────────────────────────────────────────────────────────────────
// Predicates — each represents one filter dimension
// ───────────────────────────────────────────────────────────────────────

function severityPasses(
  node: UnifiedNode,
  minSeverity: string | null,
): boolean {
  if (!minSeverity) return true;
  const minRank = SEVERITY_RANK[minSeverity.toLowerCase()] ?? 0;
  if (minRank === 0) return true;
  // Severity filter only constrains entities that *carry* a severity
  // (vulnerabilities, misconfigurations). Otherwise an agent with no
  // CVSS would always be filtered out by `severity:high` and the user
  // would see an empty graph. Match the server behaviour in
  // discovery.py /v1/graph.
  if (!node.severity) return true;
  const rank = SEVERITY_RANK[String(node.severity).toLowerCase()] ?? 0;
  if (rank === 0) return true;
  return rank >= minRank;
}

function layerPasses(
  node: UnifiedNode,
  layers: Record<LineageNodeType, boolean>,
): boolean {
  const layer = lineageNodeTypeForEntity(node.entity_type);
  if (!layer) return true; // unmapped entity types pass through
  return Boolean(layers[layer]);
}

/**
 * "Vulnerable-only" means *vulnerability-bearing paths*, not bare
 * vulnerability dots. A node passes when it is a vulnerability /
 * misconfiguration itself, or it sits on a path connected to one — i.e.
 * it shares a connected component with a vulnerability over the active
 * edge subset. Keeping the agent → server → package → CVE chain (and the
 * misconfig → resource → identity chains) is what makes fix-first mode
 * legible instead of a scatter of disconnected findings.
 */
function vulnOnlyPasses(
  node: UnifiedNode,
  vulnOnly: boolean,
  vulnReach: Set<string> | null,
): boolean {
  if (!vulnOnly) return true;
  if (
    node.entity_type === EntityType.VULNERABILITY ||
    node.entity_type === EntityType.MISCONFIGURATION
  ) {
    return true;
  }
  return vulnReach?.has(node.id) ?? false;
}

/**
 * Node IDs that share a connected component with a vulnerability or
 * misconfiguration over the given edges (undirected). Computed once per
 * filter pass when vuln-only is active.
 */
function buildVulnReachSet(
  nodes: UnifiedNode[],
  edges: UnifiedEdge[],
  findingKind?: FilterState["findingKind"],
): Set<string> {
  const seeds = nodes.filter(
    (n) =>
      findingKind === "iac"
        ? n.entity_type === EntityType.MISCONFIGURATION && n.attributes?.finding_kind === "iac"
        : n.entity_type === EntityType.VULNERABILITY || n.entity_type === EntityType.MISCONFIGURATION,
  );
  return neighborhood(nodes, edges, seeds);
}

/** Undirected context only. Never infer an access grant or walk through an unloaded node. */
function neighborhood(nodes: UnifiedNode[], edges: UnifiedEdge[], seeds: UnifiedNode[], depth = Infinity) {
  const reached = new Set(seeds.map(node => node.id));
  if (!reached.size || reached.size === nodes.length || depth <= 0) return reached;
  const neighbors = new Map(nodes.map(node => [node.id, new Set<string>()]));
  for (const edge of edges) {
    const source = neighbors.get(edge.source), target = neighbors.get(edge.target);
    if (!source || !target) continue;
    source.add(edge.target);
    target.add(edge.source);
  }
  // Advance one breadth at a time, visiting each node at most once across all roots.
  const queue = [...reached];
  let cursor = 0;
  for (let hop = 0; hop < depth && cursor < queue.length; hop++) {
    const end = queue.length;
    while (cursor < end) {
      for (const next of neighbors.get(queue[cursor++]!)!) {
        if (reached.has(next)) continue;
        reached.add(next);
        queue.push(next);
      }
    }
  }
  return reached;
}

function relationshipScopePasses(
  edge: UnifiedEdge,
  scope: FilterState["relationshipScope"],
): boolean {
  const allowed = RELATIONSHIP_SCOPE_MAP[scope];
  if (!allowed) return true;
  return allowed.has(String(edge.relationship));
}

function runtimeModePasses(
  edge: UnifiedEdge,
  mode: FilterState["runtimeMode"],
): boolean {
  if (mode === "all") return true;
  const isRuntime = RUNTIME_RELATIONSHIPS.has(String(edge.relationship));
  if (mode === "static") return !isRuntime;
  if (mode === "dynamic") return isRuntime;
  return true;
}

// ───────────────────────────────────────────────────────────────────────
interface FilterPassOptions {
  /** Skip the severity predicate (used to compute valid severities). */
  skipSeverity?: boolean;
  /** Skip the agent predicate (used to compute valid agents). */
  skipAgent?: boolean;
  /** Skip the layer predicate (used to compute valid layers). */
  skipLayer?: boolean;
  /** Skip the relationship-scope predicate (used to compute valid relationships). */
  skipRelationship?: boolean;
}

function passEdges(
  edges: UnifiedEdge[],
  filters: FilterState,
  opts: FilterPassOptions,
): UnifiedEdge[] {
  return edges.filter((e) => {
    if (
      !opts.skipRelationship &&
      !relationshipScopePasses(e, filters.relationshipScope)
    ) {
      return false;
    }
    if (!runtimeModePasses(e, filters.runtimeMode)) return false;
    return true;
  });
}

function passNodes(
  nodes: UnifiedNode[],
  edgeSubset: UnifiedEdge[],
  filters: FilterState,
  opts: FilterPassOptions,
): { nodes: UnifiedNode[] } {
  const scope = opts.skipAgent || !filters.agentName ? null : neighborhood(
    nodes, edgeSubset,
    nodes.filter(node => node.entity_type === EntityType.AGENT && (node.label || node.id) === filters.agentName),
    filters.maxDepth,
  );
  const vulnReach = filters.vulnOnly
    ? buildVulnReachSet(nodes, edgeSubset)
    : null;
  const iacReach = filters.findingKind === "iac" ? buildVulnReachSet(nodes, edgeSubset, "iac") : null;
  const filtered = nodes.filter((n) => {
    if (iacReach && (!iacReach.has(n.id) || ((n.entity_type === EntityType.MISCONFIGURATION || n.entity_type === EntityType.VULNERABILITY)
      && n.attributes?.finding_kind !== "iac"))) return false;
    if (!opts.skipLayer && !layerPasses(n, filters.layers)) return false;
    if (!opts.skipSeverity && !severityPasses(n, filters.severity))
      return false;
    if (!vulnOnlyPasses(n, filters.vulnOnly, vulnReach)) return false;
    return !scope || scope.has(n.id);
  });
  return { nodes: filtered };
}

function pruneEdgesToNodes(
  edges: UnifiedEdge[],
  nodeIds: Set<string>,
): UnifiedEdge[] {
  return edges.filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target));
}

function filterNodesToEdgeEndpoints(
  nodes: UnifiedNode[],
  edges: UnifiedEdge[],
): UnifiedNode[] {
  const endpointIds = new Set<string>();
  for (const edge of edges) {
    endpointIds.add(edge.source);
    endpointIds.add(edge.target);
  }
  return nodes.filter((node) => endpointIds.has(node.id));
}

function hasEdgeScopedFilter(filters: FilterState): boolean {
  return filters.relationshipScope !== "all" || filters.runtimeMode !== "all";
}

// ───────────────────────────────────────────────────────────────────────
// Public entry points
// ───────────────────────────────────────────────────────────────────────

/**
 * Apply all filters and compute the constraint-propagation valid-values
 * for the remaining filter dropdowns.
 */
export function applyFilters(
  graph: UnifiedGraphResponse | null | undefined,
  filters: FilterState,
): AppliedFilterResult {
  const nodes: UnifiedNode[] = graph?.nodes ?? [];
  const edges: UnifiedEdge[] = graph?.edges ?? [];

  if (nodes.length === 0) {
    return {
      nodes: [],
      edges: [],
      validValues: {
        severities: new Set(),
        agents: new Set(),
        layers: new Set(),
        relationships: new Set(),
      },
    };
  }

  // Fully-applied result (every filter active).
  const filteredEdges = passEdges(edges, filters, {});
  const { nodes: filteredNodes } = passNodes(nodes, filteredEdges, filters, {});
  const keepIds = new Set(filteredNodes.map((n) => n.id));
  const finalEdges = pruneEdgesToNodes(filteredEdges, keepIds);
  const finalNodes = hasEdgeScopedFilter(filters)
    ? filterNodesToEdgeEndpoints(filteredNodes, finalEdges)
    : filteredNodes;

  // Compute valid values by running 4 alternative passes — each one
  // skips ONE dimension so we can collect what would still appear.
  const validValues = computeValidValues(nodes, edges, filters);

  return {
    nodes: finalNodes,
    edges: finalEdges,
    validValues,
  };
}

/**
 * Compute the set of values that would survive every OTHER filter, for
 * each filter dimension.
 */
export function computeValidValues(
  nodes: UnifiedNode[],
  edges: UnifiedEdge[],
  filters: FilterState,
): FilterValidValues {
  // Severity — drop severity, keep the rest.
  const scopedEdges = passEdges(edges, filters, {});
  const { nodes: sevNodes } = passNodes(nodes, scopedEdges, filters, {
    skipSeverity: true,
  });
  const severities = new Set<string>();
  for (const n of sevNodes) {
    if (!n.severity) continue;
    const rank = SEVERITY_RANK[String(n.severity).toLowerCase()] ?? 0;
    if (rank === 0) continue;
    severities.add(String(n.severity).toLowerCase());
  }

  // An agent sees a surviving node within N undirected hops exactly when the
  // same agent is within N hops of any survivor. Walk from all survivors once.
  const { nodes: survivors } = passNodes(nodes, scopedEdges, filters, { skipAgent: true });
  const candidates = neighborhood(nodes, scopedEdges, survivors, filters.maxDepth);
  const agents = new Set<string>();
  for (const node of nodes) {
    if (node.entity_type === EntityType.AGENT && candidates.has(node.id)) agents.add(node.label || node.id);
  }

  // Layers — drop layer filter, see which entity-types survive.
  const { nodes: layerSurvivors } = passNodes(nodes, scopedEdges, filters, {
    skipLayer: true,
  });
  const layers = new Set<LineageNodeType>();
  for (const n of layerSurvivors) {
    const layer = lineageNodeTypeForEntity(n.entity_type);
    if (layer) layers.add(layer);
  }

  // Relationships — drop relationship-scope, keep the rest. Collect
  // every distinct edge.relationship that connects two surviving nodes.
  const relPassEdges = passEdges(edges, filters, { skipRelationship: true });
  const { nodes: relNodes } = passNodes(nodes, relPassEdges, filters, {});
  const relIds = new Set(relNodes.map((n) => n.id));
  const relationships = new Set<string>();
  for (const e of relPassEdges) {
    if (relIds.has(e.source) && relIds.has(e.target)) {
      relationships.add(String(e.relationship));
    }
  }

  return { severities, agents, layers, relationships };
}

// ───────────────────────────────────────────────────────────────────────
// Drift lens predicates (#3192)
// ───────────────────────────────────────────────────────────────────────

export type DriftLensFilter = "all" | "new" | "removed" | "changed" | "critical";

export const DRIFT_LENS_FILTERS: DriftLensFilter[] = [
  "all",
  "new",
  "changed",
  "critical",
  "removed",
];

export function driftFilterPasses(
  kind: ChangeKind,
  filter: DriftLensFilter,
  isCritical: boolean,
): boolean {
  if (filter === "all") return true;
  if (filter === "critical") return isCritical;
  return kind === filter;
}

/**
 * A node counts as a critical change when it appeared or drifted (new/changed)
 * *and* it carries a high-or-worse severity. Removed criticality is intentionally
 * excluded here — removed assets are surfaced by the dedicated `removed` chip.
 */
export function isCriticalChange(
  kind: ChangeKind,
  severity: string | null | undefined,
): boolean {
  if (kind !== "new" && kind !== "changed") return false;
  const rank = SEVERITY_RANK[String(severity ?? "").toLowerCase()] ?? 0;
  const highRank = SEVERITY_RANK["high"] ?? 0;
  return rank >= highRank && highRank > 0;
}

// ───────────────────────────────────────────────────────────────────────
// Runtime evidence lens (#3192 / #3610)
// ───────────────────────────────────────────────────────────────────────

export type EvidenceLensFilter =
  | "all"
  | "runtime_observed"
  | "runtime_blocked"
  | "static_scan";

export const EVIDENCE_LENS_FILTERS: EvidenceLensFilter[] = [
  "all",
  "runtime_observed",
  "runtime_blocked",
  "static_scan",
];

export function evidenceLensPasses(
  tier: "static_scan" | "runtime_observed" | "runtime_blocked" | undefined,
  filter: EvidenceLensFilter,
): boolean {
  if (filter === "all") return true;
  const effective = tier ?? "static_scan";
  return effective === filter;
}

// ───────────────────────────────────────────────────────────────────────
// URL state codec
// ───────────────────────────────────────────────────────────────────────

const URL_LAYER_KEYS: readonly LineageNodeType[] = GRAPH_URL_LAYERS;

/** Encode a FilterState into URLSearchParams (deterministic, no defaults). */
export function encodeFiltersToParams(filters: FilterState): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.agentName) params.set("agent", filters.agentName);
  if (filters.runtimeMode !== "all") params.set("runtime", filters.runtimeMode);
  if (filters.relationshipScope !== "all") {
    params.set("relationships", filters.relationshipScope);
  }
  if (filters.maxDepth !== 2) params.set("depth", String(filters.maxDepth));
  if (filters.pageSize !== 50) params.set("pageSize", String(filters.pageSize));
  if (filters.vulnOnly) params.set("vulnOnly", "1");
  if (filters.findingKind === "iac") params.set("findingKind", "iac");

  // Encode layers as a compact CSV of enabled keys, but only when the
  // layer set diverges from the focused defaults — avoids polluting
  // the URL on first load.
  const enabled = URL_LAYER_KEYS.filter((k) => filters.layers[k]);
  params.set("layers", enabled.join(","));

  return params;
}

/**
 * Decode URLSearchParams (or anything iterable like Next's
 * `ReadonlyURLSearchParams`) into a partial FilterState patch. Caller
 * applies the patch on top of `createFocusedGraphFilters()` or another
 * baseline so values absent from the URL fall back to the baseline.
 */
export function decodeFiltersFromParams(
  params: URLSearchParams | { get(name: string): string | null },
): Partial<FilterState> {
  const patch: Partial<FilterState> = {};
  const get = (k: string): string | null => {
    if (typeof (params as URLSearchParams).get === "function") {
      return (params as URLSearchParams).get(k);
    }
    return null;
  };

  const severity = get("severity");
  if (severity) patch.severity = severity;
  else if (severity === "") patch.severity = null;

  const agent = get("agent");
  if (agent) patch.agentName = agent;

  const runtime = get("runtime");
  if (runtime === "static" || runtime === "dynamic" || runtime === "all") {
    patch.runtimeMode = runtime;
  }

  const relationships = get("relationships");
  if (
    relationships === "all" ||
    relationships === "inventory" ||
    relationships === "attack" ||
    relationships === "runtime" ||
    relationships === "governance"
  ) {
    patch.relationshipScope = relationships;
  }

  const depth = get("depth");
  if (depth) {
    const n = Number(depth);
    if (Number.isFinite(n) && n > 0) patch.maxDepth = Math.min(n, 4);
  }

  const pageSize = get("pageSize");
  if (pageSize) {
    const n = Number(pageSize);
    if (Number.isFinite(n) && n > 0) patch.pageSize = Math.min(n, 500);
  }

  const vulnOnly = get("vulnOnly");
  if (vulnOnly === "1" || vulnOnly === "true") patch.vulnOnly = true;
  else if (vulnOnly === "0" || vulnOnly === "false") patch.vulnOnly = false;
  const findingKind = get("findingKind");
  if (findingKind === "iac" || findingKind === "all") patch.findingKind = findingKind;

  const layers = get("layers");
  if (layers !== null) {
    const enabled = new Set(
      layers
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    );
    const next = {} as Record<LineageNodeType, boolean>;
    for (const key of URL_LAYER_KEYS) {
      next[key] = enabled.has(key);
    }
    patch.layers = next;
  }

  return patch;
}
