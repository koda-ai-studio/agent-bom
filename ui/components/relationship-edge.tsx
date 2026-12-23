"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { BaseEdge, getBezierPath, EdgeLabelRenderer, useStore, useStoreApi, type EdgeProps } from "@xyflow/react";
import {
  ArrowRightLeft, Box, Bug, CirclePlay, Database, Eye, Fingerprint,
  GitBranch, KeyRound, Link2, LogIn, Plug, ShieldCheck, UserRoundCheck, Wrench,
  type LucideIcon,
} from "lucide-react";

import { CompactRelationshipEdge } from "@/components/graph-compact-edge";
import { accessEvidenceQualifier } from "@/lib/graph-access-evidence";
import { scheduleRelationshipLabelLayout, scheduleRelationshipLabelLayoutAfterMove } from "@/lib/relationship-label-layout";
import { relationshipEdgeLabelText } from "@/lib/graph-utils";
import { relationshipLaneFor } from "@/lib/relationship-lanes";
import { anchoredLabelPoint, relationshipPath, ROUTED_NODE_LIMIT } from "@/lib/relationship-routing";

// Icons supplement the recorded verb; they never replace its meaning or imply
// that a recorded permission has actually been exercised.
const RELATIONSHIP_ICONS: Record<string, LucideIcon> = {
  owns: UserRoundCheck,
  belongs_to: UserRoundCheck,
  uses: Plug,
  uses_framework: Plug,
  contains: Box,
  part_of: Box,
  hosts: Box,
  has_permission: KeyRound,
  can_access: KeyRound,
  used_credential: KeyRound,
  exposes_cred: KeyRound,
  shares_cred: KeyRound,
  authenticates_as: Fingerprint,
  acted_as: Fingerprint,
  assumes: LogIn,
  vulnerable_to: Bug,
  exploitable_via: Bug,
  depends_on: GitBranch,
  inherits: GitBranch,
  delegated_to: GitBranch,
  called: CirclePlay,
  invoked: CirclePlay,
  runs: CirclePlay,
  triggers: CirclePlay,
  stores: Database,
  accessed: Database,
  trace_step: GitBranch,
  protects: ShieldCheck,
  governs: ShieldCheck,
  trusts: ShieldCheck,
  observes: Eye,
  remediates: Wrench,
  configures: Wrench,
  manages: Wrench,
  lateral_path: ArrowRightLeft,
  cross_account_trust: ArrowRightLeft,
};

export function RelationshipBadge({ relationship, children }: {
  relationship: string;
  children: React.ReactNode;
}) {
  return <span className="relationship-badge">
    <RelationshipIcon relationship={relationship} />
    <span>{children}</span>
  </span>;
}

export function RelationshipIcon({ relationship }: { relationship: string }) {
  const Icon = RELATIONSHIP_ICONS[relationship] ?? Link2;
  return <Icon aria-hidden="true" width="1em" height="1em" strokeWidth={1.8} />;
}

/**
 * Every canvas chip is one inline line centred on its edge. The edge's dash
 * carries the evidence tier; the qualifier stays in assistive text, the edge's
 * hover description and the selected link.
 */
export function qualifiedLabel(relationship: string, label: React.ReactNode, data: EdgeProps["data"]): React.ReactNode {
  const qualifier = accessEvidenceQualifier(relationship, data as Parameters<typeof accessEvidenceQualifier>[1]);
  const suffix = ` · ${qualifier}`;
  if (data?.stackedQualifier && qualifier && typeof label === "string" && label.endsWith(suffix)) {
    return <span className="inline-flex flex-col items-center leading-tight"><span>{label.slice(0, -suffix.length)}</span><span className="mt-1 text-ink-secondary">{qualifier}</span></span>;
  }
  if (data?.boundedOverview || !qualifier || typeof label !== "string" || !label.endsWith(suffix)) return label;
  return <>{label.slice(0, -suffix.length)}<span className="sr-only">{suffix}</span></>;
}

// The 152px path cards have centred glyphs. Turn outside the caption,
// then enter the other glyph from the same side of the column.
function outsideColumnPath({ sourceX, sourceY, targetX, targetY }: EdgeProps): [string, number, number] {
  const x = Math.max(sourceX, targetX) + 66;
  const radius = Math.min(16, Math.abs(targetY - sourceY) / 2);
  const dy = Math.sign(targetY - sourceY) * radius;
  return [
    `M${sourceX},${sourceY} H${x - radius} Q${x},${sourceY} ${x},${sourceY + dy} V${targetY - dy} Q${x},${targetY} ${x - radius},${targetY} H${targetX}`,
    x, (sourceY + targetY) / 2,
  ];
}

export function RelationshipEdge(props: EdgeProps) {
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const edgeRef = useRef<SVGGElement>(null);
  // The focusable wrapper belongs to React Flow, outside this component.
  useLayoutEffect(() => {
    const ownsFocus = (target: EventTarget | null) => {
      const wrapper = edgeRef.current?.closest(".react-flow__edge");
      setFocused(Boolean(wrapper && target instanceof Node && wrapper.contains(target)));
    };
    const focus = (event: FocusEvent) => ownsFocus(event.target);
    const blur = (event: FocusEvent) => ownsFocus(event.relatedTarget);
    // Initialize from held focus and observe the current wrapper after remounts.
    document.addEventListener("focus", focus, true);
    document.addEventListener("blur", blur, true);
    ownsFocus(document.activeElement);
    return () => { document.removeEventListener("focus", focus, true); document.removeEventListener("blur", blur, true); };
  }, []);
  const relationship = typeof props.data?.relationship === "string" ? props.data.relationship : "";
  const nodes = useStore(state => state.nodes);
  const edges = useStore(state => state.edges);
  const portLane = useMemo(() => {
    if (props.data?.directOverview || !edges || nodes.length > ROUTED_NODE_LIMIT) return undefined;
    const placed = new Map(nodes.filter(node => !node.hidden).map(node => [node.id, node.position]));
    return relationshipLaneFor(props.id, edges, id => placed.get(id)?.y, id => placed.get(id)?.x);
  }, [edges, nodes, props.id, props.data?.directOverview]);
  const packageFinding = relationship === "vulnerable_to"
    && nodes.some(node => node.id === props.source && node.data.nodeType === "package")
    && nodes.some(node => node.id === props.target
      && (node.data.entityType === "vulnerability" || node.data.nodeType === "vulnerability"));
  const inspecting = hovered || focused || props.selected;
  const emphasized = inspecting || packageFinding || props.data?.directionEmphasis === true;
  // Endpoint types already explain package → CVE; path emphasis alone must not
  // restore its redundant chip. Explicit inspection still exposes the verb.
  const inspectLabel = inspecting || (!packageFinding && props.data?.pathEmphasis === true);
  const visibility = props.data?.labelVisibility;
  const label = visibility === "hide" ? null
    : visibility === "show" ? props.label ?? (relationship ? relationshipEdgeLabelText(relationship, props.data) : null)
      : (packageFinding || props.data?.quietLabel) && !inspectLabel ? null
        : props.label ?? (inspectLabel && relationship ? relationshipEdgeLabelText(relationship, props.data) : null);
  const zoom = useStore(state => state.transform[2]);
  const labelRef = useRef<HTMLDivElement>(null);
  const obstacles = useMemo(() => props.data?.directOverview ? [] : nodes.filter(node => !node.hidden).map(node => ({
    id: node.id, ...node.position,
    width: node.measured?.width ?? node.width ?? 240,
    height: node.measured?.height ?? node.height ?? 180,
  })), [nodes, props.data?.directOverview]);
  // Rise beside the upstream node before approaching a wide target caption.
  const earlyRise: [string, number, number] = [`M${props.sourceX},${props.sourceY} C${props.sourceX + 8},${props.sourceY} ${props.sourceX + 8},${props.targetY} ${props.targetX},${props.targetY}`,
    props.sourceX + 6 + (props.targetX - props.sourceX) / 8, (props.sourceY + props.targetY) / 2];
  // Drop through the gap between caption columns, then enter the lower row level.
  const dx = props.targetX - props.sourceX;
  const lateDescent: [string, number, number] = [`M${props.sourceX},${props.sourceY} C${props.sourceX + dx / 2},${props.sourceY} ${props.sourceX + dx / 2},${props.targetY} ${props.targetX},${props.targetY}`,
    props.sourceX + dx / 2, (props.sourceY + props.targetY) / 2];
  const [path, routeX, routeY] = props.data?.outsideColumn ? outsideColumnPath(props) : props.data?.lateDescent ? lateDescent : props.data?.earlyRise ? earlyRise : props.data?.directOverview ? getBezierPath(props) : relationshipPath(props, obstacles, props.data?.phoneLayout ? undefined : portLane);
  const anchor = props.data?.labelAnchor === "source" || props.data?.labelAnchor === "target" ? anchoredLabelPoint(props, props.data.labelAnchor) : null;
  const x = anchor?.x ?? routeX, y = anchor?.y ?? routeY;
  useLayoutEffect(() => { scheduleRelationshipLabelLayout(labelRef.current); }, [path, zoom, label, x, y, visibility, inspecting]);
  // Subscribing outside render keeps a pan from re-rendering every edge.
  const store = useStoreApi();
  useEffect(() => {
    let [panX, panY] = store.getState().transform;
    return store.subscribe(({ transform: [nextX, nextY] }) => {
      if (nextX === panX && nextY === panY) return;
      panX = nextX; panY = nextY;
      scheduleRelationshipLabelLayoutAfterMove(labelRef.current);
    });
  }, [store]);
  return <g ref={edgeRef} data-relationship={relationship || undefined} data-label-disclosure={packageFinding ? "on-demand" : undefined} onMouseEnter={() => setHovered(true)} onMouseLeave={() => setHovered(false)}>
    {typeof props.data?.hoverDescription === "string" && <title>{props.data.hoverDescription}</title>}
    <BaseEdge id={props.id} path={path} style={props.style}
      {...(emphasized && props.markerStart ? { markerStart: props.markerStart } : {})}
      {...(emphasized && props.markerEnd ? { markerEnd: props.markerEnd } : {})}
      {...(props.interactionWidth !== undefined ? { interactionWidth: props.interactionWidth } : {})} />
    {label != null && <EdgeLabelRenderer>
      <div ref={labelRef} data-label-mode={visibility ?? "auto"} data-inspecting={inspecting ? "true" : "false"} data-edge-id={props.id} data-label-x={x} data-label-y={y} className={`nodrag nopan graph-relationship-label ${props.data?.aggregate ? "graph-aggregate-label" : ""}`} style={{
        position: "absolute",
        transform: `translate(-50%, -50%) translate(${x}px, ${y}px)`,
        fontSize: Math.max(Number(props.labelStyle?.fontSize) || 12, 12.5 / Math.max(zoom, 0.16)),
        maxWidth: visibility === "show" || inspecting
          ? Math.max(76 / zoom, Math.abs(props.targetX - props.sourceX) - 24 / zoom) : undefined,
        pointerEvents: "none",
      }}>
        <RelationshipBadge relationship={relationship}>{qualifiedLabel(relationship, label, props.data)}</RelationshipBadge>
      </div>
    </EdgeLabelRenderer>}
  </g>;
}

export const relationshipEdgeTypes = { relationship: RelationshipEdge, smoothstep: RelationshipEdge, compact: CompactRelationshipEdge };
