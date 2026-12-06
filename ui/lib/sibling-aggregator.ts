/**
 * Sibling aggregation for the unified graph (#2257).
 *
 * Detects fan-outs in the rendered graph — a parent node with N or more
 * children of the same node type connected by the same edge kind — and
 * collapses those N children into a single "+N tools" / "+N packages"
 * cluster pill node. Click the pill to restore the children in place.
 *
 * The aggregation runs on the layout-ready node/edge arrays that
 * `buildUnifiedFlowGraph` produces. It is purely structural — it does not
 * touch the schema or the Python side. The cluster pill is rendered by
 * `clusterPillNode` in `lineage-nodes.tsx`.
 *
 * Threshold N is tunable per filter preset:
 *   focused mode  → 5
 *   expanded mode → 20
 */

import type { Edge, Node } from "@xyflow/react";

import { accessEvidenceQualifier } from "@/lib/graph-access-evidence";
import { relationshipLegendItem } from "@/lib/graph-utils";

import type {
  LineageNodeData,
  LineageNodeType,
} from "@/components/lineage-nodes";

export const CLUSTER_PILL_NODE_TYPE = "clusterPillNode";
export const CLUSTER_ID_PREFIX = "cluster:";

export type ClusterPillData = LineageNodeData & {
  /** Total siblings collapsed under this pill. */
  count: number;
  /** Original child node IDs the pill currently hides. */
  members: string[];
  /** The parent the cluster sits under (display + expand provenance). */
  parentId: string;
  /** The node type the children share (drives icon + label). */
  childType: LineageNodeType;
  /** Edge kind shared by every collapsed parent→child link (for restore). */
  edgeKey: string;
  /** Original incoming edges, including their evidence, retained for inspection. */
  memberEdges: Edge[];
  /** True when xyflow should render this as a pulsing "click to expand" pill. */
  isCluster: true;
};

export interface SiblingAggregateOptions {
  /** Minimum sibling count before a fan-out collapses. Defaults to 5. */
  thresholdN?: number;
  /** Keep representative inventory peers visible before grouping the remainder. */
  visibleSiblingCount?: number;
  /** IDs that must remain expanded (e.g. user clicked-through clusters). */
  expandedClusterIds?: ReadonlySet<string>;
  /** Assets whose recorded finding count discloses their findings; never pill-collapsed here. */
  findingOwners?: ReadonlySet<string> | undefined;
}

export interface SiblingAggregateResult {
  /**
   * Mixed list of original `LineageNodeData` nodes plus synthetic
   * cluster-pill nodes whose `data` carries `ClusterPillData` fields.
   * Use `isClusterPillNode()` to discriminate at the consumer.
   */
  nodes: Node<LineageNodeData>[];
  edges: Edge[];
  /**
   * Map of cluster id → member node IDs. Useful for the consumer's
   * "expand pill" callback — pop the id, add the members back to
   * `expandedClusterIds`, and re-run the aggregator.
   */
  clusters: Map<
    string,
    { parentId: string; childType: LineageNodeType; members: string[] }
  >;
}

/**
 * Threshold for the "focused" filter preset — operator triage view.
 * Five visible siblings is enough context, more is noise.
 */
export const FOCUSED_AGGREGATION_THRESHOLD = 5;

/**
 * Threshold for the "expanded" filter preset — topology review view.
 * Eight peers already exceed a readable desktop fan-out. Expansion preserves
 * every loaded member; only leaf siblings with the same relationship group.
 */
export const EXPANDED_AGGREGATION_THRESHOLD = 8;

interface SiblingGroupKey {
  parentId: string;
  edgeKind: string;
  childType: LineageNodeType;
}

function siblingGroupKey(key: SiblingGroupKey): string {
  return `${key.parentId}::${key.edgeKind}::${key.childType}`;
}

function clusterId(
  parentId: string,
  childType: LineageNodeType,
  edgeKind: string,
): string {
  return `${CLUSTER_ID_PREFIX}${parentId}:${childType}:${edgeKind}`;
}

/**
 * Walk parent→child fan-outs and replace siblings with a cluster pill.
 *
 * The function is total: when no parent fans out beyond the threshold the
 * input nodes/edges pass through unchanged and `clusters` is empty. The
 * threshold is read per-call so callers can swap it on filter-preset change
 * without rebuilding the function.
 */
const FINDING_TYPES = new Set<string>(["vulnerability", "misconfiguration"]);
const hasFindingCount = (node: Node<LineageNodeData>) => typeof (node.data.findingAggregate ?? node.data.rollup?.aggregate)?.issue_count === "number";

export function aggregateSiblings(
  nodes: Node<LineageNodeData>[],
  edges: Edge[],
  options: SiblingAggregateOptions = {},
): SiblingAggregateResult {
  const thresholdN = Math.max(
    2,
    options.thresholdN ?? FOCUSED_AGGREGATION_THRESHOLD,
  );
  const expanded = options.expandedClusterIds ?? new Set<string>();

  const nodeById = new Map(nodes.map((node) => [node.id, node]));

  // Group children by (parent, edge-kind, child-type). The edge kind is
  // pulled from the edge's `data.relationship` (set by buildUnifiedFlowGraph)
  // and falls back to the edge id so unknown shapes still cluster sensibly.
  const groups = new Map<
    string,
    {
      parentId: string;
      edgeKind: string;
      childType: LineageNodeType;
      childIds: string[];
      edgeIds: Set<string>;
    }
  >();

  for (const edge of edges) {
    const parent = nodeById.get(edge.source);
    const child = nodeById.get(edge.target);
    if (!parent || !child) continue;
    const childType = (child.data as LineageNodeData).nodeType;
    if (!childType) continue;
    // An asset with a recorded finding count discloses its findings itself, as one group that expands in a frame.
    if (FINDING_TYPES.has(childType) && (hasFindingCount(parent) || options.findingOwners?.has(parent.id))) continue;
    const edgeKind = readEdgeKind(edge);
    const key = siblingGroupKey({ parentId: parent.id, edgeKind, childType });
    const bucket = groups.get(key);
    if (bucket) {
      bucket.childIds.push(child.id);
      bucket.edgeIds.add(edge.id);
    } else {
      groups.set(key, {
        parentId: parent.id,
        edgeKind,
        childType,
        childIds: [child.id],
        edgeIds: new Set([edge.id]),
      });
    }
  }

  // Only leaf nodes can be hidden: an outgoing relationship would otherwise
  // point from an absent node or falsely become a traversable group path.
  const incoming = new Map<string, Edge[]>();
  const outgoing = new Set(edges.map((edge) => edge.source));
  for (const edge of edges) {
    const entries = incoming.get(edge.target) ?? [];
    entries.push(edge);
    incoming.set(edge.target, entries);
  }

  // A finding may be attached to both its affected package and the SBOM
  // source file. The package is the one authoritative grouping anchor; source
  // membership remains visible on separate, non-traversable summary links.
  // Multi-package or other secondary parents stay explicit on the canvas.
  const packageGroupByChild = new Map<string, string>();
  for (const node of nodes) {
    if (!["vulnerability", "misconfiguration"].includes(node.data.nodeType) || outgoing.has(node.id)) continue;
    const parents = incoming.get(node.id) ?? [];
    if (parents.length < 2) continue;
    const packageEdges = parents.filter((edge) => nodeById.get(edge.source)?.data.nodeType === "package");
    const packageIds = new Set(packageEdges.map((edge) => edge.source));
    if (packageIds.size !== 1) continue;
    const anchor = packageEdges[0]!;
    if (!parents.every((edge) => edge.source === anchor.source || nodeById.get(edge.source)?.data.nodeType === "sourceFile")) continue;
    if (!packageEdges.every((edge) => readEdgeKind(edge) === readEdgeKind(anchor))) continue;
    packageGroupByChild.set(node.id, siblingGroupKey({ parentId: anchor.source, edgeKind: readEdgeKind(anchor), childType: node.data.nodeType }));
  }

  const dropNodeIds = new Set<string>();
  const dropEdgeIds = new Set<string>();
  const addNodes: Node<LineageNodeData>[] = [];
  const addEdges: Edge[] = [];
  const clusters: SiblingAggregateResult["clusters"] = new Map();

  for (const [key, group] of groups) {
    const uniqueChildren = [...new Set(group.childIds)];
    if (uniqueChildren.length < thresholdN) continue;

    let collapsible = uniqueChildren.filter((id) =>
      !outgoing.has(id) && !dropNodeIds.has(id) &&
      ((incoming.get(id)?.length ?? 0) === 1 || packageGroupByChild.get(id) === key),
    );
    if (collapsible.length < thresholdN) continue;

    const id = clusterId(group.parentId, group.childType, group.edgeKind);

    // Operator already clicked the pill once — leave the children in place
    // and skip emitting a cluster node. The expand-state lives outside this
    // pure function so the consumer can re-aggregate without losing state.
    if (expanded.has(id)) continue;

    const visibleCount = ["vulnerability", "misconfiguration"].includes(group.childType) ? 0 : Math.max(0, options.visibleSiblingCount ?? 0);
    if (visibleCount) {
      collapsible = collapsible.sort((a, b) =>
        String(nodeById.get(a)?.data.label ?? a).localeCompare(String(nodeById.get(b)?.data.label ?? b)) || a.localeCompare(b)).slice(visibleCount);
      if (collapsible.length < 2) continue;
    }

    for (const childId of collapsible) dropNodeIds.add(childId);
    const members = new Set(collapsible);
    const memberEdges = edges.filter((edge) => members.has(edge.target));
    for (const edge of memberEdges) dropEdgeIds.add(edge.id);

    const data: ClusterPillData = {
      label: clusterLabel(group.childType, collapsible.length).replace(" ", visibleCount ? " more " : " "),
      nodeType: group.childType,
      count: collapsible.length,
      members: collapsible,
      parentId: group.parentId,
      childType: group.childType,
      edgeKey: group.edgeKind,
      memberEdges,
      isCluster: true,
    };

    addNodes.push({
      id,
      type: CLUSTER_PILL_NODE_TYPE,
      position: { x: 0, y: 0 },
      // ClusterPillData is a structural superset of LineageNodeData so
      // the cast keeps the canvas's typed renderers happy without
      // widening every consumer's Node generic.
      data: data as unknown as LineageNodeData,
    });

    // Each summary edge retains its exact parent, relationship and member
    // subset. It is a presentation aggregate, never an attack-path receipt.
    const parentLinks = new Map<string, Edge[]>();
    for (const edge of memberEdges) {
      const linkKey = JSON.stringify([edge.source, readEdgeKind(edge)]);
      const links = parentLinks.get(linkKey) ?? [];
      links.push(edge);
      parentLinks.set(linkKey, links);
    }
    for (const [linkKey, links] of parentLinks) {
      const first = links[0]!;
      const linkedMembers = [...new Set(links.map((edge) => edge.target))];
      addEdges.push({
        id: `${id}=>edge:${linkKey}`,
        source: first.source,
        target: id,
        type: "smoothstep",
        label: clusterLinkLabel(readEdgeKind(first), links),
        data: {
          relationship: readEdgeKind(first),
          isClusterEdge: true,
          traversable: false,
          members: linkedMembers,
          originalEdgeIds: links.map((edge) => edge.id),
        },
        style: { strokeDasharray: "4 4", opacity: 0.85 },
        markerEnd: { type: "arrowclosed" as never },
      });
    }

    clusters.set(id, {
      parentId: group.parentId,
      childType: group.childType,
      members: collapsible,
    });
  }

  const filteredNodes = nodes.filter((node) => !dropNodeIds.has(node.id));
  const filteredEdges = edges.filter((edge) => !dropEdgeIds.has(edge.id));

  return {
    nodes: [...filteredNodes, ...addNodes],
    edges: [...filteredEdges, ...addEdges],
    clusters,
  };
}

/**
 * The verb and evidence the grouped links share, with their count:
 * "Can Access ×6 · configured". Differing evidence is named, never hidden.
 */
function clusterLinkLabel(relationship: string, links: Edge[]): string {
  const members = new Set(links.map((edge) => edge.target)).size;
  const qualifiers = new Set(links.map((edge) => accessEvidenceQualifier(relationship, edge.data as Record<string, unknown> | undefined) ?? ""));
  const qualifier = qualifiers.size > 1 ? "mixed evidence" : [...qualifiers][0];
  const verb = relationship ? relationshipLegendItem(relationship).label : `${members === 1 ? "member" : "members"}`;
  return `${verb} ×${members}${qualifier ? ` · ${qualifier}` : ""}`;
}

/** Operator-friendly cluster pill copy. Singular vs plural matters here. */
function clusterLabel(childType: LineageNodeType, count: number): string {
  const noun = CHILD_TYPE_NOUNS[childType] ?? childType;
  return `+${count} ${noun}${count === 1 ? "" : "s"}`;
}

const CHILD_TYPE_NOUNS: Partial<Record<LineageNodeType, string>> = {
  agent: "agent",
  server: "server",
  package: "package",
  vulnerability: "CVE",
  misconfiguration: "misconfig",
  credential: "credential",
  tool: "tool",
  model: "model",
  framework: "framework",
  dataset: "dataset",
  evalSuite: "eval suite",
  container: "container",
  cloudResource: "cloud resource",
  user: "user",
  group: "group",
  serviceAccount: "service account",
  provider: "provider",
  environment: "environment",
  fleet: "fleet",
  cluster: "cluster",
  sharedServer: "shared server",
  directory: "folder",
  sourceFile: "source file",
  configFile: "config file",
  codeModule: "code module",
  ciJob: "CI job",
  apiGateway: "API gateway",
  toolCall: "tool call",
  blueprint: "blueprint",
};

function readEdgeKind(edge: Edge): string {
  const data = edge.data as Record<string, unknown> | undefined;
  if (data && typeof data["relationship"] === "string")
    return data["relationship"];
  if (typeof edge.label === "string" && edge.label.trim().length > 0)
    return edge.label;
  return edge.type ?? "edge";
}

/**
 * Type-guard: true when the node is a cluster pill emitted by
 * `aggregateSiblings`. Useful for click handlers that need to branch
 * between regular node selection and "expand cluster" behaviour.
 */
export function isClusterPillNode(node: Node<LineageNodeData>): boolean {
  return (
    (node.data as unknown as ClusterPillData | undefined)?.isCluster === true
  );
}
