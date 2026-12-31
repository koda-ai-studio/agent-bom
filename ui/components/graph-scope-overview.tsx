"use client";

import { Background, ReactFlow, ReactFlowProvider, type Node } from "@xyflow/react";
import { useCallback, useMemo, useState, type ComponentProps, type CSSProperties } from "react";
import { GraphRollupDecisionSurface } from "@/components/graph-rollup-decision-surface";
import { lineageNodeTypes, type LineageNodeData } from "@/components/lineage-nodes";
import { relationshipEdgeTypes } from "@/components/relationship-edge";
import { buildScopePreview } from "@/lib/graph-scope-preview";
import { useNarrowViewport } from "@/hooks/use-narrow-viewport";
import { CONTROLS_CLASS } from "@/lib/graph-utils";
import { legibleZoomForText } from "@/lib/graph-adaptive-frame";
import { LegibleFitControls } from "@/components/graph-legible-controls";
import { GraphFlowEdgeLegend } from "@/components/graph-flow-edge-legend";
import { SCOPE_PREVIEW_ROW } from "@/lib/graph-scope-preview";
import type { DisplayRollupEdge } from "@/lib/graph-rollup-view";
import { phoneStoryLayout } from "@/lib/graph-phone-story";
import { GraphProviderMark } from "@/components/graph-provider-mark";

import { GraphAgentConnections } from "@/components/graph-agent-connections";
import { GraphScopeFindings } from "@/components/graph-scope-findings";
import { scopeEstateComparison } from "@/lib/graph-issue-labels";
import type { GraphRollupContainer } from "@/lib/api-types";

type Props = ComponentProps<typeof GraphRollupDecisionSurface> & {
  scanId?: string | undefined; generation?: string | undefined;
  onInspectNode?: ((id: string, label: string) => void) | undefined;
};

/** Start with readable recorded connections; keep the complete returned directory one click away. */
/** Cards here draw 14px metadata at layout size, so a fit stops where it is still 11px on screen. */
const SCOPE_FIT = { padding: 0.12, minZoom: legibleZoomForText(14), maxZoom: 1 };

/** The drawn scope's height at zoom 1: its tallest side's rows of cards, a card's glyph and two-line name, and the fit padding. */
function scopeFrameHeight(rows: number): number {
  return Math.round((Math.max(0, rows - 1) * SCOPE_PREVIEW_ROW + 150) * (1 + 2 * SCOPE_FIT.padding));
}

export function GraphScopeOverview(props: Props) {
  const [unavailable, setUnavailable] = useState<string>();
  const [findings, setFindings] = useState<Pick<GraphRollupContainer, "id" | "label" | "aggregate"> & { excludeNodeIds?: string[] | undefined }>();
  const [showList, setShowList] = useState(false);
  const [rootId, setRootId] = useState<string>();
  const [edgeDetail, setEdgeDetail] = useState<string>();
  const narrow = useNarrowViewport();
  const preview = useMemo(() => buildScopePreview(props.items, props.edges, rootId) ?? buildScopePreview(props.items, props.edges), [props.items, props.edges, rootId]);
  const unavailableRoot = preview?.root.id;
  const originalUnavailable = useCallback(() => setUnavailable(unavailableRoot), [unavailableRoot]);
  if (!preview || props.edges.length < 3) return <GraphRollupDecisionSurface {...props} />;
  const scope = preview.root;
  const estateComparison = scopeEstateComparison(scope, props.estateIssueBasis);
  const originalConnections = scope.entity_type === "agent" && props.scanId && props.onInspectNode && unavailable !== scope.id;
  const contextIds = new Set(preview.edges.filter(edge => edge.data?.supportingContext).flatMap(edge => [edge.source, edge.target]).filter(id => id !== scope.id));
  const ordered = narrow ? [...preview.nodes].sort((a, b) => Number(contextIds.has(a.id)) - Number(contextIds.has(b.id))) : preview.nodes;
  const nodes: Node<LineageNodeData>[] = ordered.map((node, index) => ({ ...node,
    style: { ...node.style, "--graph-node-name-scale": 1 },
    ...(narrow ? { position: { x: 0, y: index * 230 } } : {}),
    data: { ...node.data, onExploreFindings: () => {
      const item = props.items.find(item => item.id === node.id);
      if (item) setFindings(item);
    } },
  }));
  const flow = narrow ? phoneStoryLayout(nodes, preview.edges) : { nodes, edges: preview.edges };
  return <section data-testid="graph-scope-overview" className="overflow-hidden rounded-2xl bg-surface">
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-outline px-4 py-3">
      <div className="flex min-w-0 flex-wrap items-center gap-3">
        <span className="text-sm font-semibold text-foreground">{scope.entity_type === "account" ? "Account connections" : scope.entity_type === "org" ? "Organization connections" : scope.entity_type === "agent" ? "Agent connections" : ["server", "mcp_server"].includes(scope.entity_type) ? "MCP server connections" : "Recorded connections"}</span>
        {!showList && preview.sharedProvider && <span data-testid="graph-preview-provider" className="inline-flex items-center gap-2 text-sm text-ink-secondary">
          <GraphProviderMark source={preview.sharedProvider} className="h-6 w-6" />
          {preview.sharedProvider.label} · shown {preview.nodes.every(node => node.data.entityType === "account") ? "accounts" : "nodes"}
        </span>}
        {!showList && <label className="min-w-0 text-sm"><span className="sr-only">Connection scope</span>
          <select value={preview.root.id} onChange={event => { setRootId(event.target.value); setEdgeDetail(undefined); }} className="max-w-[min(440px,70vw)] rounded-lg border border-outline bg-surface px-3 py-2 text-foreground">
            {preview.roots.map(root => <option key={root.id} value={root.id}>{root.label}</option>)}
          </select>
        </label>}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {!showList && scope.has_children && <button type="button" className="graph-page-action" onClick={() => props.onDrill(scope)}>Open scope</button>}

        <button type="button" className="graph-page-action" aria-label={showList ? "Show connections" : `Browse all ${props.items.length} nodes and scopes`} onClick={() => setShowList(value => !value)}>{showList ? "Show connections" : "Browse inventory"}</button>
      </div>
    </div>
    {unavailable === scope.id && <p role="alert" className="px-4 py-2 text-xs">Original connections could not be loaded. Showing recorded scope aggregates, not direct asset links. <button className="underline" onClick={() => setUnavailable(undefined)}>Retry original connections</button></p>}
    {showList ? <GraphRollupDecisionSurface {...props} /> : <>
      {originalConnections ? null : <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 pt-3 text-xs text-ink-secondary">
      {scope.has_children && <p data-testid="graph-preview-scope-counts">
        {scope.aggregate.descendant_count.toLocaleString()} contained nodes · {scope.direct_child_count.toLocaleString()} direct children
        {typeof scope.aggregate.issue_count === "number" && <> · {scope.aggregate.issue_count.toLocaleString()} open {scope.aggregate.issue_count === 1 ? "issue" : "issues"}</>}
        {estateComparison && <> · {estateComparison}</>}
      </p>}

        <span>{preview.shownRelationships} of {preview.availableRelationships} loaded relationships for this scope{props.completeness?.truncated ? " · partial inventory" : ""}</span>
      </div>}
      {scope.entity_type === "account" && <p className="px-4 pt-1 text-xs text-ink-secondary">Connections between assets in these account scopes, not account ownership.</p>}
      {edgeDetail && <p role="status" className="px-4 pt-3 text-sm text-ink-secondary">{edgeDetail}</p>}
      {originalConnections && props.scanId && props.onInspectNode ? <GraphAgentConnections
        onUnavailable={originalUnavailable} key={`${props.scanId}:${scope.id}`} scanId={props.scanId} rootId={scope.id} generation={props.generation}
        onInspect={props.onInspectNode} onFindings={(id, label, aggregate, excludeNodeIds) => setFindings({ id, label, aggregate, excludeNodeIds })} aggregate={scope.aggregate}
        scopeTotals={`${scope.aggregate.descendant_count} contained nodes · ${scope.direct_child_count} direct children · ${scope.aggregate.issue_count ?? "Unknown"} open ${scope.aggregate.issue_count === 1 ? "issue" : "issues"}`}
      /> : <><ReactFlowProvider key={`${preview.root.id}:${narrow}`}>
        {/* The frame is as tall as the drawn scope at full size, within the room left in the window, so a short scope
            does not sit in an empty canvas. */}
        <div style={{ height: narrow ? Math.max(...flow.nodes.map(node => node.position.y)) + 160 : `clamp(280px, min(calc(100dvh - 380px), ${scopeFrameHeight(preview.rows)}px), 560px)` }} data-testid="graph-scope-connections">
          <ReactFlow nodes={flow.nodes}
            style={{ "--graph-node-meta-size": "14px", "--graph-node-label-size": "18px", "--graph-node-glyph-size": "68px", "--graph-node-icon-size": "32px" } as CSSProperties}
            edges={flow.edges} nodeTypes={lineageNodeTypes} edgeTypes={relationshipEdgeTypes}
            fitView fitViewOptions={SCOPE_FIT} minZoom={0.35} maxZoom={1.5}
            nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }}
            onEdgeClick={(_, edge) => {
              const recorded = edge.data?.aggregate as DisplayRollupEdge | undefined;
              if (!recorded) return;
              const label = (id: string) => props.items.find(item => item.id === id)?.label ?? id;
              const direction = (row: DisplayRollupEdge, count: number) => {
                const kinds = new Set(row.directions ?? []);
                const symbol = kinds.size === 1 && kinds.has("directed") ? "→" : kinds.size === 1 && kinds.has("bidirectional") ? "↔" : "—";
                return `${label(row.source)} ${symbol} ${label(row.target)}: ${count} recorded relationships · ${row.relationships.join(", ").replaceAll("_", " ")} · ${row.directions?.join(", ") || "direction not recorded"}`;
              };
              const original = props.edges.find(row => row.source === recorded.source && row.target === recorded.target) ?? recorded;
              setEdgeDetail([direction(original, recorded.count - (recorded.reverse?.count ?? 0)), ...(recorded.reverse ? [direction(recorded.reverse, recorded.reverse.count)] : [])].join(". "));
            }}
            onNodeClick={(_, node) => { const item = props.items.find(item => item.id === node.id); if (item) props.onInvestigate(item); }}>
            <Background color="var(--border-subtle)" gap={20} size={1} />
            <LegibleFitControls position={narrow ? "top-right" : "bottom-left"} floor={SCOPE_FIT.minZoom} fitOptions={SCOPE_FIT} showInteractive={false} className={CONTROLS_CLASS} />
          </ReactFlow>
        </div>
      </ReactFlowProvider>
      <GraphFlowEdgeLegend edges={preview.edges} /></>}
    </>}
    {findings && props.scanId && props.onInspectNode && <GraphScopeFindings key={`${props.scanId}:${findings.id}`} scanId={props.scanId}
      excludeNodeIds={findings.excludeNodeIds} nodeId={findings.id} label={findings.label} expected={findings.aggregate.issue_count} onClose={() => setFindings(undefined)} onInspect={props.onInspectNode} />}
  </section>;
}
