import { recordSemanticLayer } from "@/lib/graph-semantic-columns";
import { workloadImageContext } from "@/lib/graph-workload-image";
import { internetExposure, INTERNET_ANCHOR_ID } from "@/lib/graph-internet-context";
import type { GraphNodeAggregate } from "@/lib/graph-node-aggregates";
import { graphEdgeEvidence } from "@/lib/graph-edge-evidence";
import type { AttackPath, UnifiedEdge, UnifiedGraphData, UnifiedNode } from "@/lib/graph-schema";
import { GRAPH_NODE_KIND_META } from "@/lib/graph-schema.generated";
import { relationshipEdgeLabelText } from "@/lib/graph-utils";
import { nodeContextMarkers, type NodeContextMarker } from "@/lib/attack-path-graph-markers";
import { assetKindLabel } from "@/lib/asset-icon-registry";
import { formatInventoryAgentLabel } from "@/lib/agent-topology-graph";
import { hopKey, receiptedHops } from "@/lib/hop-receipt-coverage";

/** Findings attach to the asset they affect; they are badges, not hops. */
export const FINDING_ENTITY_TYPES = new Set(["vulnerability", "misconfiguration", "drift_incident", "finding"]);
const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
/** Bound the number of other recorded paths drawn as branches. */
const MAX_CONNECTED_PATHS = 8;

/**
 * Evidence style always follows the edge envelope. A complete traversal receipt
 * can annotate a recorded edge, but cannot upgrade modeled or missing evidence.
 */
export type EdgeEvidenceStyle = "receipt" | "recorded" | "inferred" | "unrecorded";
export type PathGraphFinding = { id: string; label: string; severity: string };
export type PathGraphNode = {
  id: string;
  kind: "entity" | "group";
  displayOnly?: boolean;
  semanticOwner?: string | undefined;
  imageSubrow?: boolean | undefined;
  evidenceSources?: string[] | undefined;
  role: "entry" | "path" | "target" | "branch";
  label: string;
  typeLabel: string;
  entityType: string;
  dimensions?: UnifiedNode["dimensions"] | undefined;
  semanticLayer?: string | null | undefined;
  aggregate?: GraphNodeAggregate["aggregate"] | undefined;
  findingDisclosure?: GraphNodeAggregate["finding_disclosure"] | undefined;
  isKev?: boolean | undefined;
  findings: PathGraphFinding[];
  markers: NodeContextMarker[];
  /** The hop before this card on the drawn connected path that brings it in; branches read in their own hop order. */
  branchAfter?: string | undefined;
  /** Collapsed sibling groups only. */
  count?: number;
  parentId?: string;
};
export type PathGraphEdge = {
  displayOnly?: boolean;
  id: string;
  source: string;
  target: string;
  relationship: string;
  relationshipLabel: string;
  evidence: EdgeEvidenceStyle;
  onPath: boolean;
  bidirectional: boolean;
};
export type AttackPathGraphModel = {
  nodes: PathGraphNode[];
  edges: PathGraphEdge[];
  pathNodeIds: string[];
  /** Other recorded paths in this snapshot that share a node or edge with the selected one. */
  connectedPathCount: number;
  omittedConnectedPaths: number;
  /** Other recorded paths that reach the same finding through none of this path's assets: counted, not drawn. */
  sameFindingPaths: number;
};

export function typeLabel(entityType: string): string {
  return (GRAPH_NODE_KIND_META as Record<string, { label?: string }>)[entityType]?.label ?? entityType.replaceAll("_", " ");
}

/** The product's asset label, refined by a recorded subtype (a stage, a pod, an endpoint). */
function assetTypeLabel(node: UnifiedNode): string {
  const provider = node.dimensions?.cloud_provider ?? (typeof node.attributes?.cloud_provider === "string" ? node.attributes.cloud_provider : undefined);
  return assetKindLabel({ entityType: node.entity_type, attributes: node.attributes ?? {}, provider }) || typeLabel(node.entity_type);
}

function pluralType(entityType: string, count: number): string {
  const label = typeLabel(entityType).toLowerCase();
  if (count === 1) return label;
  return label.endsWith("y") && !/[aeiou]y$/.test(label) ? `${label.slice(0, -1)}ies` : label.endsWith("s") ? `${label}es` : `${label}s`;
}

function severityRank(severity: string): number {
  const index = SEVERITY_ORDER.indexOf(severity.toLowerCase());
  return index < 0 ? SEVERITY_ORDER.length : index;
}

function evidenceStyle(edge: UnifiedEdge): EdgeEvidenceStyle {
  const { mode } = graphEdgeEvidence(edge.evidence ?? {});
  return mode === "inferred" ? "inferred" : mode === "unknown" ? "unrecorded" : "recorded";
}

function pairKey(a: string, b: string): string {
  return a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`;
}

/** The recorded edge for one hop, honouring direction unless the edge is bidirectional. */
function hopEdge(edges: UnifiedEdge[], source: string, target: string, relationship?: string): UnifiedEdge | undefined {
  const matches = edges.filter(edge => (edge.source === source && edge.target === target)
    || (edge.direction === "bidirectional" && edge.source === target && edge.target === source));
  return matches.find(edge => edge.relationship === relationship || edge.id === relationship) ?? matches[0];
}

/** Trailing finding hops fold into the asset before them; a finding mid-chain stays a node. */
function assetHops(path: AttackPath, nodes: Map<string, UnifiedNode>): string[] {
  const hops = [...new Set(path.hops)].filter(id => nodes.has(id));
  let end = hops.length;
  while (end > 1 && FINDING_ENTITY_TYPES.has(nodes.get(hops[end - 1]!)!.entity_type)) end -= 1;
  return hops.slice(0, end);
}

function pathKey(path: AttackPath): string {
  return path.hops.join("\u0000");
}

type Draft = { nodes: Set<string>; edges: Map<string, UnifiedEdge>; onPath: Set<string> };

function addPathEdges(draft: Draft, hops: string[], path: AttackPath, edges: UnifiedEdge[], onPath: boolean) {
  for (let index = 0; index < hops.length - 1; index += 1) {
    const hopIndex = path.hops.indexOf(hops[index]!);
    const edge = hopEdge(edges, hops[index]!, hops[index + 1]!, path.edges[hopIndex]);
    if (!edge) continue;
    draft.edges.set(edge.id, edge);
    if (onPath) draft.onPath.add(edge.id);
  }
}

/** Other recorded paths that share an asset with the selected path or are one recorded edge from one. Meeting only at
 * a finding is not a branch: the same CVE in another workload is a count, or every path to a common CVE would be drawn. */
function connectedPaths(graph: UnifiedGraphData, selected: AttackPath, selectedNodes: Set<string>, nodes: Map<string, UnifiedNode>) {
  const isFinding = (id: string) => FINDING_ENTITY_TYPES.has(nodes.get(id)?.entity_type ?? "");
  const selectedHops = new Set([...selectedNodes].filter(id => !isFinding(id)));
  const adjacency = new Map<string, Set<string>>();
  for (const edge of graph.edges) {
    if (isFinding(edge.source) || isFinding(edge.target)) continue;
    for (const [a, b] of [[edge.source, edge.target], [edge.target, edge.source]] as const) {
      if (!adjacency.has(a)) adjacency.set(a, new Set());
      adjacency.get(a)!.add(b);
    }
  }
  const selectedKey = pathKey(selected);
  return (graph.attack_paths ?? [])
    .filter(other => pathKey(other) !== selectedKey)
    .map(other => ({ other, hops: assetHops(other, nodes) }))
    // A route into the selected entry is another entry choice, not a downstream branch.
    .filter(({ hops }) => hops.indexOf(selected.hops[0]!) <= 0)
    .filter(({ hops }) => hops.some(id => !isFinding(id) && (selectedHops.has(id) || [...(adjacency.get(id) ?? [])].some(next => selectedHops.has(next)))))
    .sort((a, b) => (b.other.composite_risk ?? 0) - (a.other.composite_risk ?? 0));
}

function findingsFor(id: string, graph: UnifiedGraphData, nodes: Map<string, UnifiedNode>, drawn: Set<string>): PathGraphFinding[] {
  const seen = new Map<string, PathGraphFinding>();
  for (const edge of graph.edges) {
    const other = edge.source === id ? edge.target : edge.target === id ? edge.source : null;
    const finding = other ? nodes.get(other) : undefined;
    if (!finding || drawn.has(finding.id) || !FINDING_ENTITY_TYPES.has(finding.entity_type)) continue;
    seen.set(finding.id, { id: finding.id, label: finding.label, severity: String(finding.severity ?? "unknown").toLowerCase() });
  }
  return [...seen.values()].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.id.localeCompare(b.id));
}

/** Breadth-first parent of every branch node, seeded from the selected path. */
function branchParents(draft: Draft, pathIds: string[]): Map<string, string> {
  const parents = new Map<string, string>();
  const visited = new Set(pathIds);
  const queue = [...pathIds];
  const links = [...draft.edges.values()];
  while (queue.length) {
    const current = queue.shift()!;
    for (const edge of links) {
      const next = edge.source === current ? edge.target : edge.target === current ? edge.source : null;
      if (!next || visited.has(next) || !draft.nodes.has(next)) continue;
      visited.add(next);
      parents.set(next, current);
      queue.push(next);
    }
  }
  return parents;
}

/**
 * Which branch siblings fold into one expandable count node. More than `threshold` siblings of one type always fold.
 * Past `threshold` leaf branches in the whole graph, the leaves of each card fold by type, then, if still too many,
 * into one group per card, so a fan-out never becomes a column taller than the path is wide.
 */
function foldedBranches(groups: Map<string, string[]>, parents: Map<string, string>, threshold: number): Map<string, string[]> {
  const owners = new Set(parents.values());
  const leaves = [...parents.keys()].filter(id => !owners.has(id));
  const folds = new Map([...groups].filter(([, members]) => members.length > threshold));
  const slots = () => {
    const covered = new Set([...folds.values()].flat());
    return leaves.filter(id => !covered.has(id)).length + [...folds.values()].filter(members => members.every(id => !owners.has(id))).length;
  };
  if (slots() > threshold) for (const [key, members] of groups) if (members.length > 1 && members.every(id => !owners.has(id))) folds.set(key, members);
  if (slots() <= threshold) return folds;
  const byParent = new Map<string, string[]>();
  for (const id of leaves) byParent.set(parents.get(id)!, [...(byParent.get(parents.get(id)!) ?? []), id]);
  for (const [parent, members] of byParent) {
    if (members.length < 2) continue;
    for (const [key, folded] of folds) if (folded.every(id => parents.get(id) === parent && !owners.has(id))) folds.delete(key);
    folds.set(`group:${parent}:related`, members);
  }
  return folds;
}

function descendants(root: string, parents: Map<string, string>): Set<string> {
  const out = new Set([root]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const [child, parent] of parents) if (out.has(parent) && !out.has(child)) { out.add(child); grew = true; }
  }
  return out;
}

/** Per-workload copies of one package share a name; when two drawn cards would read the same, each names its owner. */
function disambiguateTwins(cards: PathGraphNode[], graph: UnifiedGraphData, nodes: Map<string, UnifiedNode>) {
  const byName = new Map<string, PathGraphNode[]>();
  for (const card of cards) byName.set(`${card.label}\u0000${card.typeLabel}`, [...(byName.get(`${card.label}\u0000${card.typeLabel}`) ?? []), card]);
  for (const twins of byName.values()) {
    if (twins.length < 2) continue;
    for (const card of twins) {
      const owner = graph.edges.find(edge => edge.target === card.id && ["contains", "depends_on", "runs"].includes(edge.relationship));
      const ownerLabel = owner ? nodes.get(owner.source)?.label : undefined;
      card.typeLabel = `${card.typeLabel} · ${ownerLabel ? `in ${ownerLabel}` : card.id.split(":").at(-1)}`;
    }
  }
}

function withContext(graph: UnifiedGraphData, context: { nodes: UnifiedNode[]; edges: UnifiedEdge[] }): UnifiedGraphData {
  const nodeIds = new Set(graph.nodes.map(node => node.id));
  const edgeIds = new Set(graph.edges.map(edge => edge.id));
  return {
    ...graph,
    nodes: [...graph.nodes, ...context.nodes.filter(node => !nodeIds.has(node.id))],
    edges: [...graph.edges, ...context.edges.filter(edge => !edgeIds.has(edge.id))],
  };
}

export function buildAttackPathGraphModel(
  graph: UnifiedGraphData,
  path: AttackPath,
  options: {
    nodeAggregates?: ReadonlyMap<string, GraphNodeAggregate>;
    expandedGroups?: ReadonlySet<string>;
    collapseThreshold?: number;
    /** Recorded at-risk hops past the path (exploit story); drawn where a recorded edge reaches them. */
    context?: { nodes: UnifiedNode[]; edges: UnifiedEdge[] } | null | undefined;
  } = {},
): AttackPathGraphModel {
  if (options.context) graph = withContext(graph, options.context);
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const pathNodeIds = [...new Set(path.hops)].filter(id => nodes.has(id));
  const selectedHops = new Set(pathNodeIds);
  const draft: Draft = { nodes: new Set(pathNodeIds), edges: new Map(), onPath: new Set() };
  addPathEdges(draft, pathNodeIds, path, graph.edges, true);
  // A hosted agent is affected context, not an invented dependency hop.
  for (const edge of graph.edges) {
    if (edge.relationship === "hosted_on" && selectedHops.has(edge.target) && nodes.get(edge.source)?.entity_type === "agent") {
      draft.nodes.add(edge.source); draft.edges.set(edge.id, edge);
    }
  }
  const images = workloadImageContext(graph.nodes.map(node => ({ id: node.id, data: { entityType: node.entity_type } })),
    graph.edges.map(edge => ({ source: edge.source, target: edge.target, data: { relationship: edge.relationship, evidence: edge.evidence } })));
  const contextOwners = new Map<string, string>();
  for (const edge of graph.edges) {
    if (edge.relationship !== "runs" || !selectedHops.has(edge.source) || nodes.get(edge.source)?.entity_type !== "container"
      || nodes.get(edge.target)?.entity_type !== "container") continue;
    draft.nodes.add(edge.target); draft.edges.set(edge.id, edge);
    if (!selectedHops.has(edge.target) && images.owners.get(edge.target) === edge.source) contextOwners.set(edge.target, edge.source);
  }
  for (const edge of graph.edges) if (edge.relationship === "contains" && images.owners.has(edge.source)
    && draft.nodes.has(edge.source) && nodes.get(edge.target)?.semantic_layer === "package" && draft.nodes.size < 12) {
    draft.nodes.add(edge.target); draft.edges.set(edge.id, edge);
    if (!selectedHops.has(edge.target)) contextOwners.set(edge.target, edge.source);
  }


  const connected = connectedPaths(graph, path, selectedHops, nodes);
  const connectedKeys = new Set(connected.map(item => pathKey(item.other)));
  const findingHops = pathNodeIds.filter(id => FINDING_ENTITY_TYPES.has(nodes.get(id)!.entity_type));
  const sameFindingPaths = (graph.attack_paths ?? []).filter(other => pathKey(other) !== pathKey(path) && !connectedKeys.has(pathKey(other))
    && other.hops.some(id => findingHops.includes(id))).length;
  const drawnPaths: typeof connected = [];
  const visibleIds = new Set(draft.nodes);
  for (const candidate of connected) {
    if (drawnPaths.length >= MAX_CONNECTED_PATHS) break;
    const ids = new Set([...visibleIds, ...candidate.hops]);
    if (ids.size > 12) continue;
    drawnPaths.push(candidate);
    for (const id of candidate.hops) visibleIds.add(id);
  }
  const branchAfter = new Map<string, string>();
  for (const { other, hops } of drawnPaths) {
    hops.forEach(id => draft.nodes.add(id));
    addPathEdges(draft, hops, other, graph.edges, false);
    hops.forEach((id, index) => { if (index > 0 && !selectedHops.has(id) && !branchAfter.has(id)) branchAfter.set(id, hops[index - 1]!); });
  }
  for (const node of options.context?.nodes ?? []) if (!FINDING_ENTITY_TYPES.has(node.entity_type)) draft.nodes.add(node.id);
  for (const edge of options.context?.edges ?? []) if (draft.nodes.has(edge.source) && draft.nodes.has(edge.target) && !draft.edges.has(edge.id)) draft.edges.set(edge.id, edge);
  // Recorded links between the selected path and the branches it touches.
  const pathPairs = new Set([...draft.onPath].map(id => { const edge = draft.edges.get(id)!; return pairKey(edge.source, edge.target); }));
  for (const edge of graph.edges) {
    if (!draft.nodes.has(edge.source) || !draft.nodes.has(edge.target) || draft.edges.has(edge.id)) continue;
    if (!selectedHops.has(edge.source) && !selectedHops.has(edge.target)) continue;
    if (pathPairs.has(pairKey(edge.source, edge.target))) continue;
    draft.edges.set(edge.id, edge);
  }

  const threshold = options.collapseThreshold ?? 3;
  const parents = branchParents(draft, pathNodeIds);
  // A branch is drawn only when recorded edges connect it back to the selected path.
  for (const id of [...draft.nodes]) if (!selectedHops.has(id) && !parents.has(id)) draft.nodes.delete(id);
  for (const [id, edge] of draft.edges) if (!draft.nodes.has(edge.source) || !draft.nodes.has(edge.target)) draft.edges.delete(id);
  // A shared-server correlation adds nothing when both agents' use of that recorded server is drawn: the server
  // already shows it, and the derived line would loop between peers. Off-path only; a selected hop is never hidden.
  const drawnUse = new Set([...draft.edges.values()].filter(edge => edge.relationship === "uses").map(edge => pairKey(edge.source, edge.target)));
  for (const [id, edge] of draft.edges) {
    const server = edge.evidence?.server;
    if (edge.relationship !== "shares_server" || draft.onPath.has(id) || typeof server !== "string" || !draft.nodes.has(server)) continue;
    if (drawnUse.has(pairKey(edge.source, server)) && drawnUse.has(pairKey(edge.target, server))) draft.edges.delete(id);
  }
  const groups = new Map<string, string[]>();
  for (const [child, parent] of parents) {
    const key = `group:${parent}:${nodes.get(child)!.entity_type}`;
    groups.set(key, [...(groups.get(key) ?? []), child]);
  }
  const hidden = new Map<string, string>();
  const collapsed: PathGraphNode[] = [];
  const folded = foldedBranches(groups, parents, threshold);
  for (const [key, members] of folded) {
    if (options.expandedGroups?.has(key)) continue;
    for (const member of members) for (const id of descendants(member, parents)) hidden.set(id, key);
    const types = new Set(members.map(id => nodes.get(id)!.entity_type));
    const entityType = nodes.get(members[0]!)!.entity_type;
    collapsed.push({
      id: key, kind: "group", role: "branch", entityType,
      label: types.size === 1 ? `${members.length} ${pluralType(entityType, members.length)}` : `${members.length} related assets`,
      typeLabel: "Collapsed siblings", count: members.length, parentId: parents.get(members[0]!)!,
      findings: [], markers: [],
    });
  }

  // Off-path packages are sub-rows only when the graph records one owner.
  // Keep shared dependencies independent and explicit selected hops on the spine.
  for (const id of draft.nodes) {
    if (selectedHops.has(id) || nodes.get(id)?.semantic_layer !== "package") continue;
    const owners = new Set(graph.edges.filter(edge => edge.target === id
      && ["contains", "depends_on"].includes(edge.relationship)).map(edge => edge.source));
    const owner = [...owners][0];
    if (owners.size === 1 && owner && draft.nodes.has(owner) && !hidden.has(owner)) contextOwners.set(id, owner);
    else contextOwners.delete(id);
  }

  const drawnFindings = new Set([...draft.nodes].filter(id => FINDING_ENTITY_TYPES.has(nodes.get(id)!.entity_type)));
  const lastIndex = pathNodeIds.length - 1;
  const entityNodes: PathGraphNode[] = [...draft.nodes].filter(id => !hidden.has(id)).map(id => {
    const node = nodes.get(id)!;
    const index = pathNodeIds.indexOf(id);
    return {
      id, kind: "entity", label: node.entity_type === "agent" ? formatInventoryAgentLabel(node.label || id) : node.label || id, entityType: node.entity_type, dimensions: node.dimensions, semanticLayer: recordSemanticLayer(node), typeLabel: assetTypeLabel(node),
      role: index < 0 ? "branch" : index === 0 && lastIndex > 0 ? "entry" : index === lastIndex ? "target" : "path",
      branchAfter: branchAfter.get(id), semanticOwner: contextOwners.get(id), imageSubrow: contextOwners.has(id) && images.owners.has(id), evidenceSources: images.sources.get(id),
      aggregate: options.nodeAggregates?.get(id)?.aggregate,
      findingDisclosure: options.nodeAggregates?.get(id)?.finding_disclosure,
      isKev: FINDING_ENTITY_TYPES.has(node.entity_type) && node.attributes?.is_kev === true,
      findings: findingsFor(id, graph, nodes, drawnFindings),
      markers: nodeContextMarkers(node.attributes ?? {}),
    };
  });
  disambiguateTwins(entityNodes, graph, nodes);
  for (const group of collapsed) {
    const members = folded.get(group.id)!;
    group.findings = [...new Map(members.flatMap(id => findingsFor(id, graph, nodes, drawnFindings)).map(finding => [finding.id, finding])).values()]
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.id.localeCompare(b.id));
  }

  const edges: PathGraphEdge[] = [];
  const groupEdges = new Map<string, PathGraphEdge>();
  const receipted = new Set([path, ...drawnPaths.map(item => item.other)].flatMap(item => [...receiptedHops(item)]));
  const receiptFor = (edge: UnifiedEdge) => receipted.has(hopKey(edge.source, edge.target))
    || (edge.direction === "bidirectional" && receipted.has(hopKey(edge.target, edge.source)));
  for (const edge of draft.edges.values()) {
    const sourceGroup = hidden.get(edge.source), targetGroup = hidden.get(edge.target);
    const base = {
      relationship: edge.relationship,
      relationshipLabel: relationshipEdgeLabelText(edge.relationship),
      evidence: evidenceStyle(edge) === "recorded" && receiptFor(edge) ? "receipt" as const : evidenceStyle(edge),
      onPath: draft.onPath.has(edge.id),
      bidirectional: edge.direction === "bidirectional",
    };
    if (!sourceGroup && !targetGroup) {
      // A host drawn before what it hosts reads as "hosts"; on the selected path the arrow always follows the hops.
      const order = (id: string) => pathNodeIds.indexOf(id);
      const inverse = edge.relationship === "hosted_on" && nodes.get(edge.target)?.entity_type === "container"
        && !(base.onPath && order(edge.source) < order(edge.target)) && branchAfter.get(edge.target) !== edge.source;
      edges.push({ id: edge.id, source: inverse ? edge.target : edge.source, target: inverse ? edge.source : edge.target, ...base,
        ...(inverse ? {relationship: "hosts", relationshipLabel: "Hosts"} : {}) });
      continue;
    }
    // Only the link from the visible parent into the group stands in for its members.
    const group = sourceGroup ?? targetGroup!;
    const parent = collapsed.find(item => item.id === group)!.parentId!;
    if (!(edge.source === parent || edge.target === parent)) continue;
    const existing = groupEdges.get(group);
    const weakest = !existing ? base.evidence : [existing.evidence, base.evidence].includes("unrecorded") ? "unrecorded"
      : [existing.evidence, base.evidence].includes("inferred") ? "inferred"
      : existing.evidence === "receipt" && base.evidence === "receipt" ? "receipt" : "recorded";
    groupEdges.set(group, {
      id: `${group}:link`, source: edge.source === parent ? parent : group, target: edge.source === parent ? group : parent,
      ...base, evidence: weakest,
      relationshipLabel: existing && (existing.relationship !== edge.relationship || existing.relationshipLabel === "Recorded relationships") ? "Recorded relationships" : base.relationshipLabel,
    });
  }
  if (internetExposure(nodes.get(pathNodeIds[0] ?? "")?.attributes) === true) {
    let id = INTERNET_ANCHOR_ID;
    while (nodes.has(id)) id += ":context";
    const sourceId = pathNodeIds[0]!;
    const source = entityNodes.find(node => node.id === sourceId);
    if (source?.role === "entry") { source.role = "path"; source.markers = source.markers.filter(marker => marker.kind !== "internet"); }
    entityNodes.unshift({ id, kind: "entity", displayOnly: true, role: "entry", label: "Internet",
      typeLabel: "Exposure context", entityType: "external_boundary", semanticLayer: "user", findings: [], markers: [] });
    edges.unshift({ id: `${id}:${sourceId}`, source: id, target: sourceId, relationship: "exposed_to",
      relationshipLabel: "Internet exposure · recorded internet_exposed flag", evidence: "recorded", onPath: true, displayOnly: true, bidirectional: false });
    pathNodeIds.unshift(id);
  }
  return {
    nodes: [...entityNodes, ...collapsed],
    edges: [...edges, ...groupEdges.values()],
    pathNodeIds,
    connectedPathCount: connected.length,
    omittedConnectedPaths: Math.max(0, connected.length - drawnPaths.length),
    sameFindingPaths,
  };
}

/**
 * Every node the graph can show (collapsed siblings included) plus the
 * findings on them, so node and finding details resolve to recorded data.
 */
export function attackPathEvidenceGraph(
  graph: UnifiedGraphData, path: AttackPath, context?: { nodes: UnifiedNode[]; edges: UnifiedEdge[] } | null,
): UnifiedGraphData {
  if (context) graph = withContext(graph, context);
  const model = buildAttackPathGraphModel(graph, path, { collapseThreshold: Number.POSITIVE_INFINITY, context });
  const ids = new Set(model.nodes.flatMap(node => [node.id, ...node.findings.map(finding => finding.id)]));
  const nodes = graph.nodes.filter(node => ids.has(node.id));
  const edges = graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target));
  return {
    ...graph, nodes, edges, attack_paths: [path], interaction_risks: [],
    stats: { ...graph.stats, total_nodes: nodes.length, total_edges: edges.length, interaction_risk_count: 0 },
  };
}
