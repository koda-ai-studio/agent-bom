"use client";

import { GraphAttributeBadges } from "@/components/graph-attribute-badges";
import { SegmentedLabel } from "@/components/graph-segmented-label";
import { canvasCaption } from "@/lib/graph-canvas-caption";
import { GraphFindingGroupNode } from "@/components/graph-finding-group-node";
import { CompactGraphNode, type CompactNodePresentation } from "@/components/graph-compact-node";
import { CompactClusterNode } from "@/components/graph-compact-cluster";
import { agentExecutionCaption, type AgentContext } from "@/lib/graph-agent-context";
import { topologyAgentTypeLabel } from "@/lib/agent-topology-graph";

import { useEffect, useRef, type ComponentType, type ReactNode } from "react";
import { Handle, Position, useNodeId, useUpdateNodeInternals } from "@xyflow/react";
import { Bug, FolderGit2, KeyRound, Wrench } from "lucide-react";
import { graphRepositoryContext } from "@/lib/graph-repository-context";

import { mcpNodeCaption } from "@/lib/graph-mcp-caption";
import { GraphCountHint } from "@/components/graph-count-hint";
import { GraphPackageGlyph } from "@/components/graph-package-glyph";
import { GraphProviderMark } from "@/components/graph-provider-mark";
import { GraphBoundaryFrame } from "@/components/graph-boundary-frame";
import { entitySource } from "@/lib/agent-source";
import { NodeBadgeRow } from "@/components/graph-node-badges";
import { ASSET_KINDS, assetKindLabel } from "@/lib/asset-icon-registry";
import { findingSeverity, graphNodeTooltip } from "@/lib/graph-node-tooltip";
import { showsEnvironmentChip, showsProviderMark, type ScopeContext } from "@/lib/graph-scope-context";
import { GraphScopeNode } from "@/components/graph-scope-node";
import type { GraphRollupContainer, GraphCompleteness } from "@/lib/api-types";
import type { ReachBreakdown } from "@/lib/effective-reach";
import { NODE_COLOR_MAP } from "@/lib/graph-utils";
import { SEVERITY_RING_CLASSES, findingRingSeverity, nodeBadges } from "@/lib/graph-node-badges";
import { nodeGlyph } from "@/lib/graph-container-kind";
import {
  ENTITY_ICONS,
  entityIcon,
  type EntityIcon,
  type LineageNodeType,
} from "@/lib/entity-icons";

const PackageGlyph = ASSET_KINDS.package.icon;

// ENTITY_ICONS / entityIcon / LineageNodeType / EntityIcon now live in
// `@/lib/entity-icons` (the shared source of truth). Re-exported here so the
// many existing `@/components/lineage-nodes` importers keep working unchanged.
export { ENTITY_ICONS, entityIcon };
export type { EntityIcon, LineageNodeType };

export type RuntimeEvidenceTier = "static_scan" | "runtime_observed" | "runtime_blocked";

export type LineageNodeData = CompactNodePresentation & {
  label: string;
  /** On a boundary frame: the environment node it stands for. */
  frameFor?: string | undefined;
  /** Hidden by the layout because a boundary frame draws it. */
  framed?: boolean | undefined;
  /** On a boundary frame: the containment links its boundary stands for. */
  frameLinks?: number | undefined;
  semanticPathIndex?: number | undefined;
  semanticLayout?: boolean | undefined;
  phoneLayout?: boolean | undefined;
  phoneSide?: "trunk" | "left" | "right" | undefined;
  semanticOwner?: string | undefined;
  evidenceFlow?: boolean;
  /** A reading caveat a flow adds to the card's caption, such as an unmounted token. */
  flowNote?: string | undefined;
  /** Connections of this node not drawn right now, so a quiet card never reads as unconnected. */
  heldConnections?: number | undefined;
  displayOnly?: boolean;
  displayTargetId?: string;
  evidenceFlowContext?: string | undefined;
  rollup?: GraphRollupContainer | undefined;
  rollupCompact?: boolean | undefined;
  reverseFlow?: boolean;
  nodeType: LineageNodeType;
  entityType?: string | undefined;
  status?: string | undefined;
  riskScore?: number | undefined;
  riskAssessment?: import("@/lib/node-risk-assessment").NodeRiskAssessment | undefined;
  firstSeen?: string | undefined;
  lastSeen?: string | undefined;
  dataSources?: string[] | undefined;
  /** Distinguishes same-image container occurrences (inventory vs deployment). */
  occurrenceRole?: string | undefined;
  /** Presentation of recorded roles in a bounded cloud hierarchy. */
  readingFindingsGroup?: boolean;
  readingFindings?: { count: number; expanded: boolean; severity?: string | undefined; toggle: () => void } | undefined;
  readingLabel?: string | undefined;
  readingFinding?: boolean | undefined;
  readingOwner?: string | undefined;
  readingGroup?: string | undefined;
  readingConnections?: { relationship: string; label: string; targets: string[] }[] | undefined;
  /** Visible distinction for same-name nodes; never substitutes for their IDs. */
  identityContext?: string | undefined;
  agentContext?: AgentContext | undefined;
  dimensions?: import("@/lib/graph-schema").NodeDimensions | undefined;
  semanticLayer?: string | null | undefined;
  findingAggregate?: import("@/lib/api-types").GraphRollupAggregate | undefined;
  soleFinding?: { label: string; severity: string } | undefined; // the scope's one disclosed issue, named on a path
  semanticLayerIssue?: string | undefined;
  imageSubrow?: boolean | undefined;
  evidenceSources?: string[] | undefined;
  /** Manifests and image inventories that record this package, folded into its card on a correlation overview. */
  /** The Internet display anchor is drawn with a link to this node. */
  internetAnchored?: boolean;
  seenIn?: import("@/lib/graph-evidence-fold").SeenIn[] | undefined;
  onExploreFindings?: (() => void) | undefined;
  complianceTags?: string[] | undefined;
  attributes?: Record<string, unknown> | undefined;
  neighborCount?: number | undefined;
  relationshipCountsPartial?: boolean | undefined;
  sourceCount?: number | undefined;
  incomingEdgeCount?: number | undefined;
  outgoingEdgeCount?: number | undefined;
  impactCount?: number | undefined;
  maxImpactDepth?: number | undefined;
  impactByType?: Record<string, number> | undefined;
  impactCompleteness?: GraphCompleteness | undefined;
  // Agent / provider
  agentType?: string | undefined;
  agentStatus?: string | undefined;
  agentCount?: number | undefined;
  serverCount?: number | undefined;
  packageCount?: number | undefined;
  vulnCount?: number | undefined;
  vulnCountPartial?: boolean | undefined;
  countScope?: "loaded_graph" | undefined;
  countHopLimits?: Partial<Record<"agentCount" | "serverCount" | "packageCount" | "vulnCount" | "toolCount" | "credentialCount", number>> | undefined;
  // Server / Shared Server
  toolCount?: number | undefined;
  credentialCount?: number | undefined;
  command?: string | undefined;
  sharedBy?: number | undefined;
  sharedAgents?: string[] | undefined;
  // Package / model / dataset
  ecosystem?: string | undefined;
  version?: string | undefined;
  versionSource?: string | undefined;
  versionConfidence?: string | undefined;
  registryVersion?: string | undefined;
  // Vulnerability / misconfiguration
  severity?: string | undefined;
  cvssScore?: number | undefined;
  epssScore?: number | undefined;
  isKev?: boolean | undefined;
  effectiveReach?: ReachBreakdown | undefined;
  fixedVersion?: string | undefined;
  owaspTags?: string[] | undefined;
  atlasTags?: string[] | undefined;
  // Credential
  serverName?: string | undefined;
  // Tool / generic assets
  description?: string | undefined;
  // Highlighting
  dimmed?: boolean | undefined;
  highlighted?: boolean | undefined;
  isCritical?: boolean | undefined;
  // Evidence redaction tier (#2261) — per-row badge in lineage detail panel.
  evidenceTier?: "safe_to_store" | "replay_only" | undefined;
  /** Runtime evidence overlay (#3610) — static vs observed vs blocked graph paths. */
  runtimeEvidenceTier?: RuntimeEvidenceTier | undefined;
  evidenceCaptureReplay?: boolean | undefined;
  evidenceNotAfter?: string | undefined;
  renderBand?: "detail" | "summary" | "cluster" | undefined;
  /** What the node's parent scope already shows; set by the flow builder. */
  scopeContext?: ScopeContext | undefined;
};

type CardProps = {
  data: LineageNodeData;
  borderClass: string;
  bgClass: string;
  ringClass: string;
  iconClass: string;
  source?: boolean;
  target?: boolean;
  footer?: ReactNode;
  subtitle?: ReactNode;
};

const RUNTIME_EVIDENCE_CHIP: Record<
  RuntimeEvidenceTier,
  { label: string; className: string }
> = {
  static_scan: {
    label: "Static",
    className:
      "border-outline-strong bg-surface-muted text-ink-secondary",
  },
  runtime_observed: {
    label: "Observed",
    className:
      "border-sky-500/30 dark:border-sky-800/70 bg-sky-500/10 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300",
  },
  runtime_blocked: {
    label: "Blocked",
    className:
      "border-rose-500/30 dark:border-rose-800/70 bg-rose-500/10 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300",
  },
};

function RuntimeEvidenceChip({ tier }: { tier: RuntimeEvidenceTier }) {
  const chip = RUNTIME_EVIDENCE_CHIP[tier];
  return (
    <span
      className={`rounded border px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${chip.className}`}
    >
      {chip.label}
    </span>
  );
}

function ContextHandles() {
  return <>
    <Handle type="source" id="context-up" position={Position.Top} className="!h-1 !w-1 !border-0 !bg-transparent" />
    <Handle type="source" id="context" position={Position.Left} className="!h-1 !w-1 !border-0 !bg-transparent" />
    <Handle type="target" id="context" position={Position.Right} className="!h-1 !w-1 !border-0 !bg-transparent" />
  </>;
}

function NodeCard(props: CardProps) { return props.data.semanticLayout ? <CompactGraphNode {...props} /> : <DetailNodeCard {...props} />; }

function DetailNodeCard({
  data,
  borderClass,
  bgClass,
  ringClass,
  iconClass,
  source = true,
  target = true,
  subtitle,
  footer,
}: CardProps) {
  const nodeId = useNodeId();
  const updateNodeInternals = useUpdateNodeInternals();
  const glyphRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!nodeId || !glyphRef.current || typeof ResizeObserver === "undefined") return;
    // Readable glyphs resize with zoom. React Flow must remeasure their handles
    // or arrows land above the visible circle's centre after fitting the view.
    let frame = 0;
    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => updateNodeInternals(nodeId));
    });
    observer.observe(glyphRef.current);
    return () => { observer.disconnect(); cancelAnimationFrame(frame); };
  }, [nodeId, updateNodeInternals]);
  const subrow = data.semanticLayout && data.semanticOwner && ["package", "finding", "runtime_evidence"].includes(data.semanticLayer ?? "");
  const rowLayout = Boolean(subrow || data.phoneLayout);
  const compactGlyph = Boolean(rowLayout || data.imageSubrow);
  const repository = graphRepositoryContext(data);
  const Icon = repository ? FolderGit2 : nodeGlyph(data.nodeType, data.attributes, data.entityType, data.dimensions?.cloud_provider);
  const provider = repository?.source ?? (showsProviderMark(data) ? entitySource(data) : null);
  const severity = findingSeverity(data);
  const displayTitle = typeof data.attributes?.display_title === "string" && data.attributes.display_title.trim() ? data.attributes.display_title : data.label;
  const caption = data.evidenceFlow ? mcpNodeCaption(data, displayTitle) : null;
  const shortTitle = canvasCaption(displayTitle, data.entityType === "vulnerability" || data.entityType === "misconfiguration" ? data.entityType : data.nodeType);
  const isRollupContainer = data.attributes?.rollup_is_container === true;
  const { badges: allBadges, ring } = nodeBadges(data);
  const badges = allBadges.filter((badge) => badge.kind !== "provider" && (badge.kind !== "environment" || showsEnvironmentChip(data)));
  const environmentRaw = allBadges.find((badge) => badge.kind === "environment")?.raw;
  // The environment chip and the vendor mark already name these; a caption repeating them is noise.
  const named = [environmentRaw, provider ? data.dimensions?.cloud_provider ?? data.attributes?.cloud_provider : undefined, provider?.label];
  const shownSubtitle = typeof subtitle === "string" && named.some(value => typeof value === "string" && value && subtitle.trim().toLowerCase() === value.toLowerCase())
    ? undefined : subtitle;
  return (
    <div title={[graphNodeTooltip(data), data.evidenceFlowContext, ring?.description, ...(data.readingConnections ?? []).map(summary => `${summary.relationship === "hosts" ? "Hosts" : "Contains"} ${summary.label} in this view`)].filter(Boolean).join(" · ")} data-graph-entity="true" data-graph-subrow={subrow ? data.semanticOwner : undefined} data-evidence-flow={data.evidenceFlow || undefined} data-finding-owner={data.readingOwner} data-rollup-container={isRollupContainer ? "true" : undefined}
      style={{ width: "var(--graph-node-card-width, 220px)", ...(rowLayout ? { gridTemplateColumns: "var(--graph-context-glyph-size, 48px) minmax(0, 1fr)" } : {}) }}
      className={`relative w-[220px] ${rowLayout ? "grid items-start gap-x-3 text-left [&>*]:col-start-2" : "flex flex-col items-center text-center"} transition-opacity ${data.dimmed ? "opacity-25" : ""}`}>
      <div ref={glyphRef} data-image-subrow={data.imageSubrow || undefined} data-severity-ring={severity} style={{ width: compactGlyph ? "var(--graph-context-glyph-size, 48px)" : "var(--graph-node-glyph-size, 72px)", height: compactGlyph ? "var(--graph-context-glyph-size, 48px)" : "var(--graph-node-glyph-size, 72px)", ...(rowLayout ? { gridColumn: 1, gridRow: "1 / span 3" } : {}) }} className={`graph-entity-glyph relative mb-3 flex h-[72px] w-[72px] items-center justify-center rounded-full border-2 shadow-sm ${
        isRollupContainer ? "border-outline-strong bg-surface-elevated" : `${borderClass} ${bgClass}`
      } ${data.highlighted ? `ring-2 ring-offset-4 ring-offset-[var(--surface)] ${ringClass}` : ""}`}>
        {severity && <span className="sr-only" data-finding-severity={severity}>{`${severity} severity`}</span>}
        <Handle type="target" position={data.phoneLayout ? Position.Top : data.reverseFlow ? Position.Right : Position.Left}
          className={`!h-1 !w-1 !border-0 !bg-transparent ${target ? "" : "!opacity-0"}`} />
        <Handle type="source" position={data.phoneLayout ? Position.Bottom : data.reverseFlow ? Position.Left : Position.Right}
          className={`!h-1 !w-1 !border-0 !bg-transparent ${source ? "" : "!opacity-0"}`} />
        <ContextHandles />
        {data.phoneLayout && <>
          <Handle type="source" id="phone-up" position={Position.Top} className="!h-1 !w-1 !border-0 !bg-transparent" />
          <Handle type="target" id="phone-down" position={Position.Bottom} className="!h-1 !w-1 !border-0 !bg-transparent" />
          {[Position.Left, Position.Right].map(position => <span key={position}>
            <Handle type="source" id={`phone-${position}`} position={position} className="!h-1 !w-1 !border-0 !bg-transparent" />
            <Handle type="target" id={`phone-${position}`} position={position} className="!h-1 !w-1 !border-0 !bg-transparent" />
          </span>)}
        </>}
        {data.readingFindings && !data.readingFindingsGroup && <span className="absolute -left-5 -top-3"><GraphCountHint text={`${data.label}: ${data.readingFindings.count} distinct open finding${data.readingFindings.count === 1 ? "" : "s"} in this asset's containment scope${data.readingFindings.severity ? ` · highest severity: ${data.readingFindings.severity}` : " · severity not rated"}. Click to ${data.readingFindings.expanded ? "collapse" : "expand"} loaded findings.`}><button type="button" data-finding-disclosure
          aria-label={`${data.readingFindings.expanded ? "Collapse" : "Expand"} ${data.readingFindings.count} finding${data.readingFindings.count === 1 ? "" : "s"} for ${data.label}`}
          aria-expanded={data.readingFindings.expanded}
          title=""
          onClick={event => { event.stopPropagation(); data.readingFindings!.toggle(); }}
          className="nodrag nopan flex min-h-10 min-w-10 items-center justify-center rounded-full border-2 border-outline-strong bg-surface-elevated px-2 font-semibold text-foreground shadow-sm"
          style={{ fontSize: "var(--graph-node-meta-size, 12px)", ...(data.readingFindings.severity ? { borderColor: `var(--severity-ring-${data.readingFindings.severity})` } : {}) }}>
          {data.readingFindings.count}<span className="sr-only"> findings</span>
        </button></GraphCountHint></span>}
        <GraphPackageGlyph ecosystem={data.nodeType === "package" ? allBadges.find(badge => badge.kind === "ecosystem")?.value : undefined} fallback={<Icon aria-hidden="true" style={{ width: compactGlyph ? "var(--graph-context-icon-size, 24px)" : "var(--graph-node-icon-size, 32px)", height: compactGlyph ? "var(--graph-context-icon-size, 24px)" : "var(--graph-node-icon-size, 32px)" }} className={`h-8 w-8 ${iconClass}`} />} />
        {/* A contrasting vendor badge above the caption, shown once per scope. */}
        {provider && <GraphProviderMark source={provider} attributes={repository ? undefined : data.attributes} className="graph-provider-mark-node absolute" />}
        {data.heldConnections ? <span data-testid="graph-held-connections" title={`${data.heldConnections} more ${data.heldConnections === 1 ? "connection" : "connections"} not drawn`} style={{ fontSize: "var(--graph-node-meta-size, 12px)" }}
          className="absolute -bottom-1 -right-2 rounded-full border border-outline bg-surface px-1.5 font-medium leading-snug text-ink-secondary">+{data.heldConnections}<span className="sr-only"> more connections not drawn</span></span> : null}
      </div>
      {data.semanticLayout
        ? <span data-semantic-name title={displayTitle} className={`mb-1 line-clamp-2 w-full min-w-0 whitespace-normal break-words text-lg font-semibold leading-[1.2] text-foreground ${rowLayout ? "col-start-2" : ""}`} style={{ fontSize: "var(--graph-node-label-size, 18px)" }}>{displayTitle}</span>
        : <SegmentedLabel caption text={caption?.title ?? (repository?.slug || shortTitle.text)} className="mb-1 line-clamp-3 w-full min-w-0 text-lg font-semibold leading-[1.2] text-foreground" style={{ fontSize: "var(--graph-node-label-size, 18px)" }} />}
      {shortTitle.shortened && !caption && !repository && <span className="sr-only">{displayTitle}</span>}
      {/* The vendor mark names the provider; a second text chip would repeat it. */}
      <NodeBadgeRow badges={badges}>
        <span data-graph-caption data-entity-role style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} className={data.semanticLayout ? "block w-full truncate text-xs text-ink-secondary" : "text-xs text-ink-secondary"}>
          {(data.nodeType === "misconfiguration" && data.attributes?.finding_kind === "iac" ? "IaC finding" : caption?.meta) ?? data.readingLabel ?? (repository ? "Repository" : data.nodeType === "agent" ? (data.agentType && topologyAgentTypeLabel(data.agentType).toLowerCase() !== displayTitle.trim().toLowerCase() ? topologyAgentTypeLabel(data.agentType) : "Agent") : assetKindLabel({ entityType: data.entityType, nodeType: data.nodeType, attributes: data.attributes, provider: data.dimensions?.cloud_provider }))}
        </span>
        {data.occurrenceRole && <span style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} data-testid="graph-occurrence-role" className="whitespace-nowrap rounded border border-outline-strong px-1 text-xs font-medium uppercase tracking-wide text-ink-secondary">{data.occurrenceRole}</span>}
      </NodeBadgeRow>
      {data.semanticLayout && <GraphAttributeBadges data={data} />}
      {repository && !repository.source && <span className="text-xs text-ink-secondary" style={{ fontSize: "var(--graph-node-meta-size, 12px)" }}>{repository.host}</span>}
      {!data.evidenceFlow && data.identityContext && <p data-testid="graph-identity-context" className="mt-1 max-w-full break-words text-xs text-ink-secondary" style={{ fontSize: "var(--graph-node-meta-size, 12px)" }}>{data.identityContext}</p>}

      {data.runtimeEvidenceTier && data.runtimeEvidenceTier !== "static_scan" && <div className="mt-1">
        <RuntimeEvidenceChip tier={data.runtimeEvidenceTier} />
      </div>}
      {!data.evidenceFlow && shownSubtitle && <div style={data.nodeType === "agent" ? { fontSize: "var(--graph-node-meta-size, 12px)", lineHeight: 1.3 } : undefined} title={typeof shownSubtitle === "string" ? shownSubtitle : undefined} className={`${data.nodeType === "agent" ? "" : "graph-node-context "}mt-1 max-w-full truncate text-xs leading-4 text-ink-secondary`}>{shownSubtitle}</div>}
      {!data.evidenceFlow && footer && <div className={`${data.nodeType === "vulnerability" || data.nodeType === "misconfiguration" ? "" : "graph-node-context "}mt-1 flex max-w-full flex-wrap items-baseline justify-center gap-x-2`} title={data.countScope === "loaded_graph" ? graphCountDescription(data) : undefined}>
        {footer}
      </div>}
    </div>
  );
}

function linkedCount(count: number, singular: string): string {
  return `${count} linked ${singular}${count === 1 ? "" : "s"}`;
}

function graphCountDescription(data: LineageNodeData): string {
  const labels = { agentCount: "agents", serverCount: "servers", packageCount: "packages", vulnCount: "findings", toolCount: "tools", credentialCount: "credentials" };
  const limits = Object.entries(data.countHopLimits ?? {}).map(([key, depth]) => `${labels[key as keyof typeof labels]}: ${depth} hop${depth === 1 ? "" : "s"}`).join("; ");
  return `${limits.charAt(0).toUpperCase()}${limits.slice(1)}. Distinct entities linked in the loaded graph; these bounded counts are not inventory totals or proof of access.`;
}

function AgentNode({ data }: { data: LineageNodeData }) {
  const notConfigured = data.agentStatus === "installed-not-configured";
  return (
    <NodeCard
      data={data}
      borderClass={
        notConfigured
          ? "border-yellow-500 border-dashed"
          : "border-emerald-500 dark:border-emerald-600"
      }
      bgClass={
        notConfigured
          ? "bg-yellow-50 dark:bg-yellow-950/80"
          : "bg-emerald-50 dark:bg-emerald-950/80"
      }
      ringClass="ring-emerald-400"
      iconClass="text-emerald-600 dark:text-emerald-400"
      target={false}
      subtitle={data.agentContext?.execution.items.length ? agentExecutionCaption(data.agentContext) : undefined}
      footer={
        <div className="mt-1 flex flex-wrap justify-center gap-x-2 gap-y-1 text-xs text-ink-secondary">
          {data.serverCount !== undefined && (
            <span>{linkedCount(data.serverCount, "server")}</span>
          )}
          {data.packageCount !== undefined && (
            <span>{linkedCount(data.packageCount, "package")}</span>
          )}
          {(data.vulnCount ?? 0) > 0 && (
            <span className="text-red-700 dark:text-red-300">{linkedCount(data.vulnCount ?? 0, "finding")}</span>
          )}
        </div>
      }
    />
  );
}

function ProviderNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-outline"
      bgClass="bg-surface"
      ringClass="ring-[var(--border-strong)]"
      iconClass="text-ink-tertiary"
      target={false}
      footer={
        data.agentCount !== undefined ? (
          <div className="mt-1 text-xs text-ink-tertiary">
            {linkedCount(data.agentCount, "agent")}
          </div>
        ) : undefined
      }
    />
  );
}

function IdentityNode({
  data,
  borderClass,
  bgClass,
  ringClass,
  iconClass,
  subtitle,
}: {
  data: LineageNodeData;
  borderClass: string;
  bgClass: string;
  ringClass: string;
  iconClass: string;
  subtitle?: ReactNode;
}) {
  return (
    <NodeCard
      data={data}
      borderClass={borderClass}
      bgClass={bgClass}
      ringClass={ringClass}
      iconClass={iconClass}
      subtitle={subtitle}
    />
  );
}

function UserNode({ data }: { data: LineageNodeData }) {
  return (
    <IdentityNode
      data={data}
      borderClass="border-emerald-400 dark:border-emerald-700"
      bgClass="bg-emerald-50 dark:bg-emerald-950/60"
      ringClass="ring-emerald-400"
      iconClass="text-emerald-600 dark:text-emerald-300"
      subtitle={data.description}
    />
  );
}

function GroupNode({ data }: { data: LineageNodeData }) {
  return (
    <IdentityNode
      data={data}
      borderClass="border-fuchsia-400 dark:border-fuchsia-700"
      bgClass="bg-fuchsia-50 dark:bg-fuchsia-950/55"
      ringClass="ring-fuchsia-400"
      iconClass="text-fuchsia-600 dark:text-fuchsia-300"
      subtitle={data.description}
    />
  );
}

function ServiceAccountNode({ data }: { data: LineageNodeData }) {
  return (
    <IdentityNode
      data={data}
      borderClass="border-amber-400 dark:border-amber-700"
      bgClass="bg-amber-50 dark:bg-amber-950/55"
      ringClass="ring-amber-400"
      iconClass="text-amber-600 dark:text-amber-300"
      subtitle={data.description}
    />
  );
}

function StructureNode({
  data,
  borderClass,
  bgClass,
  ringClass,
  iconClass,
}: {
  data: LineageNodeData;
  borderClass: string;
  bgClass: string;
  ringClass: string;
  iconClass: string;
}) {
  return (
    <NodeCard
      data={data}
      borderClass={borderClass}
      bgClass={bgClass}
      ringClass={ringClass}
      iconClass={iconClass}
      subtitle={data.description}
      footer={
        <div className="mt-1 flex flex-wrap justify-center gap-x-2 gap-y-1 text-xs text-ink-secondary">
          {data.agentCount !== undefined && (
            <span>{linkedCount(data.agentCount, "agent")}</span>
          )}
          {data.serverCount !== undefined && (
            <span>{linkedCount(data.serverCount, "server")}</span>
          )}
        </div>
      }
    />
  );
}

function EnvironmentNode({ data }: { data: LineageNodeData }) {
  return (
    <StructureNode
      data={data}
      borderClass="border-teal-400 dark:border-teal-700"
      bgClass="bg-teal-50 dark:bg-teal-950/55"
      ringClass="ring-teal-400"
      iconClass="text-teal-600 dark:text-teal-300"
    />
  );
}

function FleetNode({ data }: { data: LineageNodeData }) {
  return (
    <StructureNode
      data={data}
      borderClass="border-cyan-400 dark:border-cyan-700"
      bgClass="bg-cyan-50 dark:bg-cyan-950/55"
      ringClass="ring-cyan-400"
      iconClass="text-cyan-600 dark:text-cyan-300"
    />
  );
}

function ClusterNode({ data }: { data: LineageNodeData }) {
  return (
    <StructureNode
      data={data}
      borderClass="border-sky-400 dark:border-sky-700"
      bgClass="bg-sky-50 dark:bg-sky-950/55"
      ringClass="ring-sky-400"
      iconClass="text-sky-600 dark:text-sky-300"
    />
  );
}

function ServerNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-blue-500 dark:border-blue-600"
      bgClass="bg-blue-50 dark:bg-blue-950/80"
      ringClass="ring-blue-400"
      iconClass="text-blue-600 dark:text-blue-400"
      subtitle={data.command}
      footer={(data.toolCount ?? 0) + (data.credentialCount ?? 0) + (data.packageCount ?? 0) > 0 ? (
        <div className="mt-1 flex flex-wrap justify-center gap-2">
          {data.toolCount !== undefined && data.toolCount > 0 && (
            <span className="flex items-center gap-0.5 text-xs text-purple-700 dark:text-purple-300">
              <Wrench className="w-2.5 h-2.5" /> {data.toolCount}
            </span>
          )}
          {data.credentialCount !== undefined && data.credentialCount > 0 && (
            <span className="flex items-center gap-0.5 text-xs text-amber-800 dark:text-amber-300">
              <KeyRound className="w-2.5 h-2.5" /> {data.credentialCount}
            </span>
          )}
          {data.packageCount !== undefined && data.packageCount > 0 && (
            <span className="flex items-center gap-0.5 text-xs text-ink-secondary">
              <PackageGlyph className="w-2.5 h-2.5" /> {data.packageCount}
            </span>
          )}
        </div>
      ) : undefined}
    />
  );
}

function PackageNode({ data }: { data: LineageNodeData }) {
  const hasVulns = (data.vulnCount ?? 0) > 0;
  const provenance = data.versionSource
    ? `${data.versionSource}${data.versionConfidence ? ` · ${data.versionConfidence}` : ""}`
    : "";
  const ecosystem = nodeBadges(data).badges.some((badge) => badge.kind === "ecosystem") ? "" : data.ecosystem;
  return (
    <NodeCard
      data={data}
      // The full ring belongs to findings; linked vulnerabilities show as the dot and the count below.
      borderClass="border-outline"
      bgClass="bg-surface"
      ringClass="ring-[var(--border-strong)]"
      iconClass="text-ink-tertiary"
      subtitle={
        data.version
          ? `${data.version}${ecosystem ? ` · ${ecosystem}` : ""}${provenance ? ` · ${provenance}` : ""}`
          : ecosystem
      }
      footer={
        hasVulns ? (
          <div className="mt-1 text-xs text-red-700 dark:text-red-300">
            <Bug className="w-2.5 h-2.5 inline mr-0.5" />
            {data.vulnCount}
          </div>
        ) : undefined
      }
    />
  );
}

/** A finding's ring is its one severity indicator (shared ring tokens); KEV is a separate fact. */
const UNRATED_RING = "border-outline-strong border-dashed";

function FindingNode({ data, accentClass }: { data: LineageNodeData; accentClass: string }) {
  const severity = findingRingSeverity(data);
  return (
    <NodeCard
      data={data}
      borderClass={severity ? SEVERITY_RING_CLASSES[severity] : UNRATED_RING}
      bgClass="bg-surface"
      ringClass="ring-white/50"
      iconClass={accentClass}
      source={false}
      footer={data.isKev ? (
        <div className="graph-finding-metadata mt-1 flex justify-center">
          <span title="Listed in the CISA Known Exploited Vulnerabilities catalog" style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} className="rounded border border-red-700 bg-red-900 px-1.5 py-0.5 font-mono text-xs text-red-300">KEV</span>
        </div>
      ) : undefined}
    />
  );
}

function VulnNode({ data }: { data: LineageNodeData }) {
  return <FindingNode data={data} accentClass="text-red-700 dark:text-red-300" />;
}

function MisconfigNode({ data }: { data: LineageNodeData }) {
  return <FindingNode data={data} accentClass="text-orange-600 dark:text-orange-300" />;
}

function CredentialNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-amber-500 border-dashed"
      bgClass="bg-amber-50 dark:bg-amber-950/60"
      ringClass="ring-amber-400"
      iconClass="text-amber-600 dark:text-amber-400"
      source={false}
      subtitle={data.serverName}
    />
  );
}

function ToolNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-purple-500 dark:border-purple-600"
      bgClass="bg-purple-50 dark:bg-purple-950/60"
      ringClass="ring-purple-400"
      iconClass="text-purple-600 dark:text-purple-400"
      source={false}
      subtitle={data.description}
    />
  );
}

function ModelNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-violet-500 dark:border-violet-600"
      bgClass="bg-violet-50 dark:bg-violet-950/70"
      ringClass="ring-violet-400"
      iconClass="text-violet-600 dark:text-violet-300"
      subtitle={data.description}
    />
  );
}

function DatasetNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-cyan-500 dark:border-cyan-600"
      bgClass="bg-cyan-50 dark:bg-cyan-950/70"
      ringClass="ring-cyan-400"
      iconClass="text-cyan-600 dark:text-cyan-300"
      subtitle={data.description}
    />
  );
}

function EvalSuiteNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-lime-600 dark:border-lime-600"
      bgClass="bg-lime-50 dark:bg-lime-950/70"
      ringClass="ring-lime-400"
      iconClass="text-lime-700 dark:text-lime-300"
      subtitle={data.description}
    />
  );
}

function ContainerNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-indigo-500 dark:border-indigo-600"
      bgClass="bg-indigo-50 dark:bg-indigo-950/70"
      ringClass="ring-indigo-400"
      iconClass="text-indigo-600 dark:text-indigo-300"
      subtitle={data.description}
    />
  );
}

function CloudResourceNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-sky-500 dark:border-sky-600"
      bgClass="bg-sky-50 dark:bg-sky-950/70"
      ringClass="ring-sky-400"
      iconClass="text-sky-600 dark:text-sky-300"
      subtitle={data.description}
    />
  );
}

/**
 * Cluster pill (#2257 — sibling aggregation).
 *
 * Visually distinct rounded pill that absorbs N siblings of the same type
 * and edge kind. Subtle pulse signals "click me to expand". The data shape
 * is the union of `LineageNodeData` + extra cluster fields injected by
 * `aggregateSiblings` — we read the cluster fields off `data` defensively
 * because the renderer is registered globally and any node could in theory
 * land here under that key.
 */
function ClusterPillNode({ data }: { data: LineageNodeData }) {
  if (data.semanticLayout) return <CompactClusterNode data={data} />;
  const cluster = data as LineageNodeData & {
    count?: number;
    childType?: LineageNodeType;
  };
  const count = cluster.count ?? 0;
  const childType = (cluster.childType ?? cluster.nodeType) as LineageNodeType;
  const Icon = entityIcon(childType);
  return (
    <div
      data-testid="cluster-pill"
      data-cluster-count={count}
      className="relative rounded-full border border-sky-400/60 bg-sky-500/10 px-3 py-1.5 shadow-lg backdrop-blur hover:border-sky-300 hover:bg-sky-500/15 cluster-pill-pulse cursor-pointer"
      title="Click to expand"
    >
      <Handle
        type="target"
        position={data.reverseFlow ? Position.Right : Position.Left}
        className="!w-2 !h-2 !bg-sky-300"
      />
      <Handle
        type="source"
        position={data.reverseFlow ? Position.Left : Position.Right}
        className="!w-2 !h-2 !bg-sky-300"
      />
      <button type="button" aria-label={`Expand ${count} ${childType === "vulnerability" ? "findings" : "members"}`} style={{ fontSize: "var(--graph-group-label-size, 18px)" }} className="nodrag nopan flex items-center gap-1.5 rounded-full focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-sky-500">
        <Icon className="h-[1em] w-[1em] shrink-0 text-sky-700 dark:text-sky-200" />
        <span className="text-inherit font-semibold text-sky-900 dark:text-sky-100 whitespace-nowrap">
          {data.label}
        </span>
        <span className="text-inherit text-sky-800 dark:text-sky-300/80">
          expand
        </span>
      </button>
    </div>
  );
}

function SharedServerNode({ data }: { data: LineageNodeData }) {
  return (
    <NodeCard
      data={data}
      borderClass="border-cyan-400"
      bgClass="bg-cyan-50 dark:bg-cyan-950/80"
      ringClass="ring-cyan-300"
      iconClass="text-cyan-600 dark:text-cyan-300"
      subtitle={data.command}
      footer={
        <div className="flex gap-2 mt-1">
          {data.sharedBy && (
            <span className="text-xs px-1.5 py-0.5 rounded bg-cyan-100 text-cyan-700 border border-cyan-300 font-mono dark:bg-cyan-900/60 dark:text-cyan-300 dark:border-cyan-700">
              Shared by {data.sharedBy}
            </span>
          )}
          {data.packageCount !== undefined && data.packageCount > 0 && (
            <span className="flex items-center gap-0.5 text-xs text-ink-secondary">
              <PackageGlyph className="w-2.5 h-2.5" /> {data.packageCount}
            </span>
          )}
        </div>
      }
    />
  );
}

/**
 * Summary-band renderer (#2257 LOD): compact dot with severity badge + label.
 *
 * Used when 0.4 <= zoom < 1.0 — the operator can still parse a label and a
 * one-glance severity/CVE-count chip but the canvas isn't drowning in chips
 * and footers. The same data shape as `LineageNodeData` so swap-in is free.
 */
function SummaryNode({ data }: { data: LineageNodeData }) {
  const sev = (data.severity ?? "").toLowerCase();
  const accent =
    sev === "critical"
      ? "border-red-500 bg-red-100 text-red-950 dark:bg-red-950/70 dark:text-red-200"
      : sev === "high"
        ? "border-orange-500 bg-orange-100 text-orange-950 dark:bg-orange-950/60 dark:text-orange-200"
        : sev === "medium"
          ? "border-yellow-500 bg-yellow-100 text-yellow-950 dark:bg-yellow-950/55 dark:text-yellow-200"
          : "border-outline bg-surface text-foreground";
  const vulnCount = data.vulnCount ?? 0;
  return (
    <div
      data-testid="summary-node"
      title={graphNodeTooltip(data)}
      style={{ maxWidth: "var(--graph-node-card-width, 220px)" }}
      className={`min-w-[112px] max-w-[180px] rounded-lg border px-2.5 py-1.5 shadow transition-opacity ${accent} ${
        data.dimmed ? "opacity-25" : ""
      } ${data.highlighted ? "ring-2 ring-sky-400" : ""}`}
    >
      <Handle
        type="target"
        position={data.reverseFlow ? Position.Right : Position.Left}
        className="!w-1.5 !h-1.5"
      />
      <Handle
        type="source"
        position={data.reverseFlow ? Position.Left : Position.Right}
        className="!w-1.5 !h-1.5"
      />
      <ContextHandles />
      <div className="flex items-center gap-1">
        <span style={{ fontSize: "var(--graph-node-label-size, 18px)" }} className="min-w-0 flex-1 break-words line-clamp-2 text-xs font-semibold leading-tight">
          {data.label}
        </span>
        {vulnCount > 0 && (
          <span style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} className="ml-auto rounded bg-white/70 px-1 text-xs font-mono dark:bg-black/40">
            {vulnCount}
          </span>
        )}
      </div>
    </div>
  );
}

/**
 * Cluster-band renderer (#2257 LOD): one bubble per node — the operator
 * is zoomed too far out for labels to be readable anyway, so we render a
 * coloured circle keyed by entity type. The entity colour comes from the
 * standard ENTITY_COLOR_MAP via the parent's `nodeType`.
 */
function ClusterBubbleNode({ data }: { data: LineageNodeData }) {
  const color = CLUSTER_BUBBLE_COLORS[data.nodeType] ?? "#52525b";
  return (
    <div
      data-testid="cluster-bubble"
      className={`rounded-full border-2 transition-opacity ${
        data.dimmed ? "opacity-25" : ""
      } ${data.highlighted ? "ring-2 ring-sky-400" : ""}`}
      style={{
        width: 18,
        height: 18,
        backgroundColor: `${color}cc`,
        borderColor: color,
      }}
    >
      <Handle
        type="target"
        position={data.reverseFlow ? Position.Right : Position.Left}
        className="!w-1 !h-1 !bg-transparent !border-0"
      />
      <Handle
        type="source"
        position={data.reverseFlow ? Position.Left : Position.Right}
        className="!w-1 !h-1 !bg-transparent !border-0"
      />
      <ContextHandles />
    </div>
  );
}

const CLUSTER_BUBBLE_COLORS: Record<LineageNodeType, string> = NODE_COLOR_MAP;

const DETAIL_RENDERERS: Record<
  LineageNodeType,
  ComponentType<{ data: LineageNodeData }>
> = {
  provider: ProviderNode,
  agent: AgentNode,
  user: UserNode,
  group: GroupNode,
  serviceAccount: ServiceAccountNode,
  environment: EnvironmentNode,
  fleet: FleetNode,
  cluster: ClusterNode,
  server: ServerNode,
  sharedServer: SharedServerNode,
  package: PackageNode,
  vulnerability: VulnNode,
  misconfiguration: MisconfigNode,
  credential: CredentialNode,
  tool: ToolNode,
  model: ModelNode,
  framework: ModelNode,
  dataset: DatasetNode,
  evalSuite: EvalSuiteNode,
  container: ContainerNode,
  cloudResource: CloudResourceNode,
  org: ProviderNode,
  account: ProviderNode,
  role: CredentialNode,
  policy: CredentialNode,
  servicePrincipal: ServiceAccountNode,
  federatedIdentity: ServiceAccountNode,
  managedIdentity: ServiceAccountNode,
  accessGrant: CredentialNode,
  accessPolicy: CredentialNode,
  driftIncident: MisconfigNode,
  dataStore: CloudResourceNode,
  directory: ContainerNode,
  sourceFile: PackageNode,
  configFile: PackageNode,
  codeModule: PackageNode,
  ciJob: ToolNode,
  apiGateway: CloudResourceNode,
  toolCall: ToolNode,
  blueprint: CredentialNode,
};

function AdaptiveLineageNode({ data }: { data: LineageNodeData }) {
  if (data.rollup && !data.semanticLayout) return <GraphScopeNode item={data.rollup} identityContext={data.identityContext} compact={data.rollupCompact} dimmed={data.dimmed} highlighted={data.highlighted} />;
  if (data.renderBand === "cluster") return <ClusterBubbleNode data={data} />;
  if (data.renderBand === "summary") return <SummaryNode data={data} />;
  const Renderer = DETAIL_RENDERERS[data.nodeType] ?? SummaryNode;
  return <Renderer data={data} />;
}

export const lineageNodeTypesAdaptive = {
  findingGroupNode: GraphFindingGroupNode,
  providerNode: AdaptiveLineageNode,
  agentNode: AdaptiveLineageNode,
  userNode: AdaptiveLineageNode,
  groupNode: AdaptiveLineageNode,
  serviceAccountNode: AdaptiveLineageNode,
  environmentNode: AdaptiveLineageNode,
  fleetNode: AdaptiveLineageNode,
  clusterNode: AdaptiveLineageNode,
  serverNode: AdaptiveLineageNode,
  packageNode: AdaptiveLineageNode,
  vulnNode: AdaptiveLineageNode,
  misconfigNode: AdaptiveLineageNode,
  credentialNode: AdaptiveLineageNode,
  toolNode: AdaptiveLineageNode,
  modelNode: AdaptiveLineageNode,
  frameworkNode: AdaptiveLineageNode,
  datasetNode: AdaptiveLineageNode,
  evalSuiteNode: AdaptiveLineageNode,
  containerNode: AdaptiveLineageNode,
  cloudResourceNode: AdaptiveLineageNode,
  sharedServerNode: AdaptiveLineageNode,
  managedIdentityNode: AdaptiveLineageNode,
  accessGrantNode: AdaptiveLineageNode,
  accessPolicyNode: AdaptiveLineageNode,
  driftIncidentNode: AdaptiveLineageNode,
  dataStoreNode: AdaptiveLineageNode,
  clusterPillNode: ClusterPillNode,
  boundaryFrame: GraphBoundaryFrame,
};

/** Detail renderers used by bounded investigations, with evidence metadata. */
export const lineageNodeTypes = {
  findingGroupNode: GraphFindingGroupNode,
  providerNode: ProviderNode,
  agentNode: AgentNode,
  userNode: UserNode,
  groupNode: GroupNode,
  serviceAccountNode: ServiceAccountNode,
  environmentNode: EnvironmentNode,
  fleetNode: FleetNode,
  clusterNode: ClusterNode,
  serverNode: ServerNode,
  packageNode: PackageNode,
  vulnNode: VulnNode,
  misconfigNode: MisconfigNode,
  credentialNode: CredentialNode,
  toolNode: ToolNode,
  modelNode: ModelNode,
  frameworkNode: ModelNode,
  datasetNode: DatasetNode,
  evalSuiteNode: EvalSuiteNode,
  containerNode: ContainerNode,
  cloudResourceNode: CloudResourceNode,
  sharedServerNode: SharedServerNode,
  managedIdentityNode: ServiceAccountNode,
  accessGrantNode: CredentialNode,
  accessPolicyNode: CredentialNode,
  driftIncidentNode: MisconfigNode,
  dataStoreNode: CloudResourceNode,
  clusterPillNode: ClusterPillNode,
  boundaryFrame: GraphBoundaryFrame,
};
