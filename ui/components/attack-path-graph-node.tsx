"use client";

import { Handle, Position, type NodeProps, type Node } from "@xyflow/react";
import { Layers, Radio } from "lucide-react";
import { Fragment, type CSSProperties } from "react";

import { GraphSourceTag } from "@/components/graph-source-tag";
import { assetKindIcon } from "@/lib/asset-icon-registry";
import { entityIcon } from "@/lib/entity-icons";
import { lineageNodeTypeForEntity } from "@/lib/graph-entity-mapping";
import { assetTone, pathTone } from "@/lib/attack-path-palette";
import { GraphInternetGlobe } from "@/components/graph-internet-globe";
import { FINDING_ENTITY_TYPES, type PathGraphNode } from "@/lib/attack-path-graph-model";
import { MARKER_META, type NodeContextMarker } from "@/lib/attack-path-graph-markers";
import { PATH_NODE } from "@/lib/attack-path-graph-layout";
import { BRANCH_DROP, BRANCH_INSET, GLYPH_CENTER_Y, glyphInsetX } from "@/lib/attack-path-graph-routes";
import { labelSegments } from "@/lib/graph-label-breaks";
import { issueSeverity } from "@/lib/graph-issue-severity";

export type AttackPathNodeData = {
  node: PathGraphNode;
  vertical: boolean;
  exposedEntry?: boolean;
  onOpenFindings: (nodeId: string, findingIds: string[]) => void;
  onExpandGroup: (groupId: string) => void;
};
export type AttackPathFlowNode = Node<AttackPathNodeData, "attackPathNode">;

const GLYPH_INSET_X = glyphInsetX(PATH_NODE.width);
const BOX: CSSProperties = { width: PATH_NODE.width, height: PATH_NODE.height };
/** Names wrap to two lines under the glyph, only at a separator, before truncating; the full name is on hover. */
const NAME = "pointer-events-auto block w-full rounded-t bg-surface px-1 pt-0.5 text-[15px] font-semibold leading-tight line-clamp-2 whitespace-normal [overflow-wrap:anywhere]";
const SUBTITLE = "pointer-events-auto block w-full truncate rounded-b bg-surface px-1 pb-0.5 pt-0.5 text-[13px] leading-tight";
const RATED = new Set(["critical", "high", "medium", "low"]);
const ROLE_CAPTION: Record<PathGraphNode["role"], string> = { entry: "Entry", path: "", target: "At risk", branch: "" };

export function severityStyle(severity: string): CSSProperties {
  if (!RATED.has(severity)) return { background: "var(--surface-elevated)", borderColor: "var(--border-strong)", color: "var(--foreground)" };
  return {
    background: `linear-gradient(var(--severity-${severity}-bg), var(--severity-${severity}-bg)), var(--surface)`,
    borderColor: `var(--severity-${severity}-border)`,
    color: `var(--severity-${severity})`,
  };
}

/** The visible name with a break opportunity after each separator, so no line ends inside a token. */
export function NodeName({ label, className }: { label: string; className: string }) {
  return (
    <span data-node-label className={className} title={label} aria-label={label}>
      {labelSegments(label, 16).map((segment, index, all) => <Fragment key={index}>{segment}{index < all.length - 1 ? <wbr /> : null}</Fragment>)}
    </span>
  );
}

export function FindingBadge({ node, onOpen }: { node: PathGraphNode; onOpen: AttackPathNodeData["onOpenFindings"] }) {
  const aggregate = node.findingDisclosure ?? node.aggregate;
  if (!aggregate || !aggregate.issue_count || FINDING_ENTITY_TYPES.has(node.entityType)) return null;
  const { issue_count: count } = aggregate;
  const worst = issueSeverity(aggregate) ?? (count ? "unknown" : "none");
  const label = node.findingDisclosure?.exclude_node_ids.length
    ? `${count} additional findings on ${node.label}, ${node.aggregate?.issue_count} in scope, worst ${worst}`
    : `Findings (${count}) on ${node.label}, worst ${worst}`;
  const className = "nodrag nopan absolute -right-2 -top-2 z-10 inline-flex h-[22px] min-w-[22px] items-center justify-center rounded-full border px-1 text-[13px] font-semibold tabular-nums";
  const content = count;
  return node.findings.length ? <button type="button" aria-label={`${label}. Open loaded findings`} title={label} data-severity={worst} data-node-badge="findings"
    onClick={event => { event.stopPropagation(); onOpen(node.id, node.findings.map(finding => finding.id)); }}
    className={className} style={severityStyle(worst)}>{content}</button>
    : <span aria-label={label} title={label} data-severity={worst} data-node-badge="findings" className={className} style={severityStyle(worst)}>{content}</span>;
}

function Markers({ markers }: { markers: NodeContextMarker[] }) {
  if (markers.length === 0) return null;
  return (
    // A row above the glyph, growing left, so no marker sits where an edge enters.
    <span className="absolute -top-3 right-[calc(100%-14px)] z-10 flex flex-row-reverse gap-0.5">
      {markers.map(marker => {
        const Icon = MARKER_META[marker.kind].Icon;
        return (
          <span key={marker.kind} role="img" aria-label={marker.label} title={marker.label} data-marker={marker.kind}
            className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-outline-strong bg-surface text-foreground shadow-sm">
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
        );
      })}
    </span>
  );
}

function Handles({ vertical, small = false }: { vertical: boolean; small?: boolean }) {
  const inset = GLYPH_INSET_X + (small ? 8 : 0);
  const hidden = "!h-1 !w-1 !min-h-0 !min-w-0 !border-0 !bg-transparent";
  return vertical ? <>
    <Handle type="target" position={Position.Top} className={hidden} />
    <Handle type="source" position={Position.Bottom} className={hidden} />
    <Handle id="reverse" type="source" position={Position.Top} className={hidden} />
    <Handle id="reverse" type="target" position={Position.Bottom} className={hidden} />
    {[Position.Left, Position.Right].map(position => <Fragment key={position}>
      <Handle id={`context-${position}`} type="source" position={position} className={hidden} style={{ top: GLYPH_CENTER_Y, [position]: inset }} />
      <Handle id={`context-${position}`} type="target" position={position} className={hidden} style={{ top: GLYPH_CENTER_Y, [position]: inset }} />
    </Fragment>)}
  </> : <>
    {/* An edge with no handle id takes the first measured handle of its type: the reading-order pair renders first. */}
    <Handle type="target" position={Position.Left} className={hidden} style={{ top: GLYPH_CENTER_Y, left: inset }} />
    <Handle type="source" position={Position.Right} className={hidden} style={{ top: GLYPH_CENTER_Y, right: inset }} />
    <Handle id="context" type="source" position={Position.Left} className={hidden} style={{ top: GLYPH_CENTER_Y, left: inset }} />
    <Handle id="context" type="target" position={Position.Right} className={hidden} style={{ top: GLYPH_CENTER_Y, right: inset }} />
    <Handle id="side" type="source" position={Position.Right} className={hidden} style={{ top: GLYPH_CENTER_Y, right: inset }} />
    {/* A link changing row meets the upper card low on its glyph's rim, below the path line and the hop name over it. */}
    <Handle id="branch" type="source" position={Position.Right} className={hidden} style={{ top: GLYPH_CENTER_Y + BRANCH_DROP(small), right: inset + BRANCH_INSET(small) }} />
    <Handle id="branch" type="target" position={Position.Left} className={hidden} style={{ top: GLYPH_CENTER_Y + BRANCH_DROP(small), left: inset + BRANCH_INSET(small) }} />
  </>;
}

export function AttackPathGraphNode({ data }: NodeProps<AttackPathFlowNode>) {
  const { node, vertical } = data;
  if (node.kind === "group") return <GroupNode data={data} />;
  const lineageType = lineageNodeTypeForEntity(node.entityType);
  const Icon = node.identity ? assetKindIcon(node.identity.kind) : entityIcon(lineageType ?? undefined);
  const tone = node.displayOnly ? "exposure" : assetTone(lineageType, node.identity?.kind);
  const counted = Boolean((node.findingDisclosure ?? node.aggregate)?.issue_count);
  const caption = node.displayOnly ? "" : ROLE_CAPTION[node.role];
  return (
    <div data-testid={`attack-path-node-${node.id}`} data-role={node.role} title={`${node.label} · ${node.typeLabel}`}
      style={BOX} className="pointer-events-none flex flex-col items-center text-center">
      <Handles vertical={vertical} />
      <div data-node-glyph data-tone={tone}
        className={`pointer-events-auto relative mt-1.5 flex h-14 w-14 shrink-0 items-center justify-center rounded-full ${pathTone[tone]} ${node.displayOnly ? "" : "border-2 border-current"}`}
        style={{ background: "color-mix(in srgb, currentColor 8%, var(--surface))" }}>
        {node.displayOnly ? <span className="absolute -inset-2"><GraphInternetGlobe /></span>
          : <Icon className="h-7 w-7" style={{ strokeWidth: 1.8 }} aria-hidden="true" />}
        {node.identity?.source && <span className={`absolute z-10 flex ${vertical ? (counted ? "-right-12 -top-3" : "-right-7 -top-3") : "bottom-[calc(100%+5px)] left-1/2 -translate-x-1/2"}`}>
          <GraphSourceTag identity={node.identity} compact={vertical || !!node.markers.length || counted} />
        </span>}
        {data.exposedEntry && <Radio aria-hidden="true" className={`absolute h-5 w-5 text-orange-700 dark:text-orange-300 ${vertical || node.identity?.source ? "-left-5 -top-2" : "-top-6 left-1/2 -translate-x-1/2"}`} />}
        <Markers markers={node.markers} />
        {node.isKev && <span className="absolute -bottom-2 rounded border border-red-500 bg-surface px-1 text-xs text-red-700 dark:text-red-300">KEV</span>}
        <FindingBadge node={node} onOpen={data.onOpenFindings} />
      </div>
      {!!node.aggregate?.exposed_count && <span className="text-xs text-ink-secondary">{node.aggregate.exposed_count} exposed entities</span>}
      {node.evidenceSources?.length ? <span className="flex flex-wrap justify-center gap-1 text-xs text-ink-secondary">{node.evidenceSources.map(source => <span key={source} className="rounded border border-outline px-1">{source}</span>)}</span> : null}
      {/* Below the glyph no line ever runs, so the whole name block takes clicks. */}
      <div data-node-label className="pointer-events-auto w-full flex-1 pt-2">
      <NodeName label={node.label} className={`${NAME} text-foreground ${node.displayOnly ? "mt-1 text-[17px]" : ""}`} />
      <span data-node-label className={`${SUBTITLE} text-ink-secondary`}>
        {node.typeLabel}{caption ? <span className={`font-semibold ${pathTone[tone]}`}> · {caption}</span> : null}
      </span>
      </div>
    </div>
  );
}

function GroupNode({ data }: { data: AttackPathNodeData }) {
  const { node, vertical } = data;
  return (
    <div data-testid={`attack-path-node-${node.id}`} data-role="group" title={`${node.label} share this connection`}
      style={BOX} className="pointer-events-none flex flex-col items-center text-center">
      <Handles vertical={vertical} />
      <div data-node-glyph className="pointer-events-auto relative mt-1.5 flex h-14 w-14 items-center justify-center rounded-full border border-dashed border-outline-strong bg-surface-elevated text-foreground">
        <Layers className="h-5 w-5" aria-hidden="true" />
        <FindingBadge node={node} onOpen={data.onOpenFindings} />
      </div>
      <NodeName label={node.label} className={`mt-2 ${NAME} text-ink-secondary`} />
      <button type="button" aria-label={`Expand ${node.label}`}
        onClick={event => { event.stopPropagation(); data.onExpandGroup(node.id); }}
        className="pointer-events-auto nodrag nopan rounded-b bg-surface px-1 text-xs font-medium text-[color:var(--accent)] underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-[color:var(--focus-ring)]">
        Expand
      </button>
    </div>
  );
}

export const attackPathNodeTypes = { attackPathNode: AttackPathGraphNode };
