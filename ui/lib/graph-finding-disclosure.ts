
import { issueSeverity } from "@/lib/graph-issue-severity";
import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { mixedEvidenceFlow } from "@/lib/graph-mixed-flow";
import { frameExpandedFindings } from "@/lib/graph-finding-frame";
import type { GraphRollupContainer } from "@/lib/api-contracts/graph-views";

export function withFindingDrilldowns(nodes: Node<LineageNodeData>[], open: (item: GraphRollupContainer) => void, inspect?: (node: Node<LineageNodeData>) => void) {
  const drilled = nodes.map(node => {
    const rollup = node.data.rollup;
    if (!rollup?.has_children) return inspect && !node.data.displayOnly && !["vulnerability", "misconfiguration"].includes(node.data.nodeType)
      ? { ...node, data: { ...node.data, onExploreFindings: () => inspect({ ...node, data: { ...node.data, inspectFindings: true } }) } } : node;
    const explore = () => open(rollup);
    return { ...node, data: { ...node.data, onExploreFindings: explore,
      ...(node.data.readingFindings ? { readingFindings: { ...node.data.readingFindings, toggle: explore } } : {}) } };
  });
  // A finding frame's "View all" opens its owner's complete findings list.
  const explorers = new Map(drilled.map(node => [node.id, node.data.onExploreFindings]));
  return drilled.map(node => node.data.findingFrame && node.data.displayTargetId
    ? { ...node, data: { ...node.data, findingFrame: { ...node.data.findingFrame, viewAll: explorers.get(node.data.displayTargetId) } } } : node);
}

const GROUP_COLUMN_GAP = 240;

/** Display-only disclosure: canonical IDs, direction and evidence stay intact. */
export function cloudFindingDisclosure(nodes: Node<LineageNodeData>[], edges: Edge[], expanded: ReadonlySet<string>, toggle: (id: string) => void, preservePositions = false, foldPathFindings = false) {
  const groups = new Map<string, Node<LineageNodeData>[]>();
  const visibleIds = new Set(nodes.filter(n => !n.hidden).map(n => n.id));
  const byId = new Map(nodes.map(node => [node.id, node]));
  for (const n of nodes) if (!n.hidden && (foldPathFindings || n.data.semanticPathIndex === undefined) && n.data.readingOwner && visibleIds.has(n.data.readingOwner)
    && typeof (byId.get(n.data.readingOwner)?.data.findingAggregate ?? byId.get(n.data.readingOwner)?.data.rollup?.aggregate)?.issue_count === "number") {
    groups.set(n.data.readingOwner, [...(groups.get(n.data.readingOwner) ?? []), n]);
  }
  const groupedIds = new Set([...groups.values()].flatMap(findings => findings.map(node => node.id)));
  if (!groups.size) return { nodes, edges, groupedIds };
  // Only an expanded group opens as a frame; findings of an owner without a recorded count stay as they are.
  const framed = new Set([...expanded].filter(owner => groups.has(owner)));
  const mapped = nodes.map(n => {
    const findings = groups.get(n.id);
    const severity = issueSeverity(n.data.findingAggregate ?? n.data.rollup?.aggregate);
    return { ...n, hidden: n.hidden || Boolean(groupedIds.has(n.id) && n.data.readingOwner && !expanded.has(n.data.readingOwner)),
      data: { ...n.data, ...(findings ? { readingFindingsGroup: !expanded.has(n.id) && (n.data.findingAggregate ?? n.data.rollup!.aggregate).issue_count! > 1, readingFindings: { count: (n.data.findingAggregate ?? n.data.rollup!.aggregate).issue_count!, expanded: expanded.has(n.id), severity, toggle: () => toggle(n.id) } } : {}) } };
  });
  const hidden = new Set(mapped.filter(n => n.hidden).map(n => n.id));
  const mappedEdges = edges.map(e => ({ ...e, hidden: e.hidden || hidden.has(e.source) || hidden.has(e.target) }));
  const groupNodes: Node<LineageNodeData>[] = [];
  const groupEdges: Edge[] = [];
  for (const owner of groups.keys()) {
    if (expanded.has(owner)) continue;
    const asset = mapped.find(n => n.id === owner)!;
    let id = `display:findings:${owner}`;
    while (nodes.some(n => n.id === id) || groupNodes.some(n => n.id === id)) id += ":group";
    const count = (asset.data.findingAggregate ?? asset.data.rollup!.aggregate).issue_count!;
    if (count === 1) continue; // The owner badge is the complete disclosure for a single contextual finding.
    const grouped = `${count} finding${count === 1 ? "" : "s"}`;
    groupNodes.push({ id, initialWidth: 200, initialHeight: 120, draggable: false, type: "findingGroupNode", position: { x: asset.position.x + GROUP_COLUMN_GAP, y: asset.position.y }, ariaLabel: `Findings for ${asset.data.label}: ${count}`,
      data: { label: "Findings", nodeType: "misconfiguration", displayOnly: true, displayTargetId: owner,
        rollup: asset.data.rollup, findingAggregate: asset.data.findingAggregate, semanticLayout: true, semanticLayer: "finding", semanticOwner: owner,
        description: asset.data.label, readingFindings: { ...asset.data.readingFindings, count, expanded: false, toggle: () => toggle(owner) } } });
    groupEdges.push({ id: `${id}:summary`, source: owner, target: id, type: asset.data.semanticLayout ? "compact" : "smoothstep", label: "Has findings", ariaLabel: `${asset.data.label} has ${grouped}`,
      data: { displayOnly: true, relationship: "finding_group", traversable: false, quietLabel: true } });
  }
  // The bounded layout places each group one step right of its owner; operator positions are kept otherwise.
  if (preservePositions) return { ...frameExpandedFindings([...mapped, ...groupNodes], [...mappedEdges, ...groupEdges], framed, toggle), groupedIds };
  const layout = mixedEvidenceFlow([...mapped, ...groupNodes], [...mappedEdges, ...groupEdges]);
  return { ...frameExpandedFindings(layout.nodes, layout.edges, framed, toggle), groupedIds };
}
