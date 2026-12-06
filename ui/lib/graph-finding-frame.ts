import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";

/** Cells shown in one frame; the rest stay one click away in the asset's findings list. */
export const FRAME_CELLS = 9;
const MAX_COLUMNS = 3;
const CELL_WIDTH = 340;
const CELL_HEIGHT = 230;
const PAD_X = 40;
const PAD_TOP = 110;
const PAD_BOTTOM = 90;
const COLUMN_GAP = 320;
const FRAME_GAP = 80;

type FlowNode = Node<LineageNodeData>;
export type FindingFrame = { count: number; shown: number; width: number; height: number; anchorY: number; collapse?: (() => void) | undefined; viewAll?: (() => void) | undefined };

/**
 * Packs each expanded owner's findings into a bounded grid inside one frame, in a findings
 * column right of the map, instead of one finding per row. One link joins owner and frame;
 * the per-finding links stay recorded but are not drawn while framed.
 */
export function frameExpandedFindings(nodes: FlowNode[], edges: Edge[], expanded: ReadonlySet<string>, collapse: (owner: string) => void, collapsible?: ReadonlySet<string>) {
  const byOwner = new Map<string, FlowNode[]>();
  for (const node of nodes) {
    const owner = node.data.readingOwner;
    if (!node.hidden && owner && expanded.has(owner)) byOwner.set(owner, [...(byOwner.get(owner) ?? []), node]);
  }
  const owners = [...byOwner.keys()].flatMap(id => {
    const owner = nodes.find(node => node.id === id && !node.hidden);
    return owner && byOwner.get(id)!.length > 1 ? [owner] : [];
  }).sort((a, b) => a.position.y - b.position.y || a.id.localeCompare(b.id));
  if (!owners.length) return { nodes, edges };
  const framed = new Set(owners.flatMap(owner => byOwner.get(owner.id)!.map(node => node.id)));
  const assets = nodes.filter(node => !node.hidden && !framed.has(node.id));
  const left = Math.max(...assets.map(node => node.position.x)) + COLUMN_GAP;
  const placed = new Map<string, { x: number; y: number }>();
  const hide = new Set<string>();
  const frames: FlowNode[] = [];
  const links: Edge[] = [];
  let floor = -Infinity;
  for (const owner of owners) {
    const findings = byOwner.get(owner.id)!.slice().sort(bySeverity);
    const shown = findings.slice(0, FRAME_CELLS);
    for (const node of findings.slice(FRAME_CELLS)) hide.add(node.id);
    const columns = Math.min(MAX_COLUMNS, Math.ceil(Math.sqrt(shown.length)));
    const rows = Math.ceil(shown.length / columns);
    const width = columns * CELL_WIDTH + 2 * PAD_X, height = rows * CELL_HEIGHT + PAD_TOP + PAD_BOTTOM;
    const top = Math.max(owner.position.y - height / 2, floor);
    floor = top + height + FRAME_GAP;
    shown.forEach((node, index) => placed.set(node.id, { x: left + PAD_X + (index % columns) * CELL_WIDTH, y: top + PAD_TOP + Math.floor(index / columns) * CELL_HEIGHT }));
    const id = `display:finding-frame:${owner.id}`;
    const count = owner.data.readingFindings?.count ?? findings.length;
    frames.push({ id, type: "findingFrameNode", position: { x: left, y: top }, zIndex: -1, draggable: false, selectable: false, focusable: false,
      width, height, initialWidth: width, initialHeight: height,
      data: { label: "Findings", nodeType: "misconfiguration", displayOnly: true, displayTargetId: owner.id, description: owner.data.label,
        findingFrame: { count: Math.max(count, findings.length), shown: shown.length, width, height, anchorY: Math.min(height - 24, Math.max(24, owner.position.y - top + 24)),
          collapse: !collapsible || collapsible.has(owner.id) ? () => collapse(owner.id) : undefined } } });
    links.push({ id: `${id}:summary`, source: owner.id, target: id, type: "smoothstep", ariaLabel: `${owner.data.label} has ${count} findings`,
      data: { displayOnly: true, relationship: "finding_group", traversable: false, quietLabel: true } });
  }
  return {
    nodes: [...frames, ...nodes.map(node => placed.has(node.id) ? { ...node, position: placed.get(node.id)!, data: { ...node.data, inFindingFrame: true } } : hide.has(node.id) ? { ...node, hidden: true } : node)],
    edges: [...edges.map(edge => framed.has(edge.source) || framed.has(edge.target) ? { ...edge, hidden: true } : edge), ...links],
  };
}

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
function bySeverity(a: FlowNode, b: FlowNode) {
  const rank = (node: FlowNode) => RANK[String(node.data.severity ?? "").toLowerCase()] ?? 4;
  return rank(a) - rank(b) || a.data.label.localeCompare(b.data.label);
}
