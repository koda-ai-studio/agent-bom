"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Background, ReactFlow, ReactFlowProvider, type Node, type Edge } from "@xyflow/react";
import { api, type GraphQueryResponse, type UnifiedGraphResponse } from "@/lib/api";
import type { GraphRollupAggregate } from "@/lib/api-types";
import { isStaticDemo } from "@/lib/static-demo";
import { useGraphNodeAggregates } from "@/lib/graph-node-aggregates";
import { buildUnifiedFlowGraph } from "@/lib/unified-graph-flow";
import { scopeEvidenceGraph } from "@/lib/graph-scope-evidence";
import type { CSSProperties } from "react";
import { lineageNodeTypes, type LineageNodeData } from "@/components/lineage-nodes";
import { relationshipEdgeTypes } from "@/components/relationship-edge";
import { createExpandedGraphFilters } from "@/components/lineage-filter";
import { useDisplayNodeMeasurements } from "@/hooks/use-display-node-measurements";
import { useNarrowViewport } from "@/hooks/use-narrow-viewport";
import { LegibleFitControls } from "@/components/graph-legible-controls";
import { CONTROLS_CLASS } from "@/lib/graph-utils";
import { withInternetAnchor, INTERNET_ANCHOR_ID, internetExposure } from "@/lib/graph-internet-context";
import { GraphEdgeFocusBoundary } from "@/components/graph-edge-focus-boundary";
import { GraphScopeContext } from "@/components/graph-scope-context";
import { graphEdgeEvidence } from "@/lib/graph-edge-evidence";
import { scopeBreadcrumb } from "@/lib/graph-recorded-boundaries";
import { GraphScopeBreadcrumb } from "@/components/graph-recorded-boundaries";
import { GraphAgentDetailsPanel } from "@/components/graph-agent-details-panel";
import { GraphDirectConnections } from "@/components/graph-direct-connections";
import { GraphAgentRelationshipTable } from "@/components/graph-agent-relationship-table";
import { GraphCredentialTrace } from "@/components/graph-credential-trace";
import { credentialTrace } from "@/lib/graph-credential-trace";
import { agentPathGraph } from "@/lib/graph-agent-path";
import { fittedCanvasHeight, useRoomBelow } from "@/hooks/use-room-below";

const FIT = { padding: 0.15, minZoom: 0.65, maxZoom: 1 };

export function GraphAgentConnections({ scanId, rootId, generation, onInspect, onFindings, aggregate, onUnavailable, scopeTotals }: {
  onUnavailable: () => void;
  /** The scope's contained counts, shown in the details panel. */
  scopeTotals?: string | undefined;
  scanId: string; rootId: string; generation?: string | undefined;
  onInspect: (id: string, label: string) => void; onFindings: (id: string, label: string, aggregate: GraphRollupAggregate, excludeNodeIds?: string[]) => void; aggregate: GraphRollupAggregate;
}) {
  const [response, setResponse] = useState<GraphQueryResponse | UnifiedGraphResponse>();
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);
  const [entry, setEntry] = useState<"exposure" | "identity">("exposure");
  const trigger = useRef<HTMLButtonElement>(null);
  const [investigating, setInvestigating] = useState(false);
  const trace = useMemo(() => response && response.scan_id === scanId
    && (!generation || response.snapshot_generation === generation)
    ? credentialTrace(response, rootId) : null, [response, scanId, rootId, generation]);
  const [direct, setDirect] = useState(false);
  const [neighbors, setNeighbors] = useState(false);
  const [contextOpen, setContextOpen] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [canvasRef, room] = useRoomBelow();
  const [view, setView] = useState<"graph" | "table">("graph");
  const [showFindings, setShowFindings] = useState(true);
  const [details, setDetails] = useState(false);
  const narrow = useNarrowViewport();
  useEffect(() => {
    const controller = new AbortController();
    setResponse(undefined); setError(false);
    const read = isStaticDemo() ? api.getGraph({ scanId, limit: 200, view: "full" }) : api.queryGraph({ roots: [rootId], scan_id: scanId, snapshot_generation: generation, direction: "both", max_depth: 4,
      max_nodes: 64, max_edges: 128, timeout_ms: 2500, traversable_only: false, include_roots: true, include_attack_paths: false },
    { signal: controller.signal });
    read.then(value => { if (!controller.signal.aborted) {
      if (value.scan_id !== scanId || !value.nodes.some(node => node.id === rootId)) throw new Error("Scope response mismatch");
      setResponse(value);
    } })
      .catch(() => { if (!controller.signal.aborted) { setError(true); onUnavailable(); } });
    return () => controller.abort();
  }, [scanId, rootId, generation, retry, onUnavailable]);
  const graph = useMemo(() => {
    if (!response) return null;
    const { snapshot_generation, ...data } = response;
    return scopeEvidenceGraph({ ...data, ...(snapshot_generation ? { snapshot_generation } : {}) }, rootId, !neighbors);
  }, [response, rootId, neighbors]);
  const records = useGraphNodeAggregates(scanId, graph?.nodes.map(node => node.id) ?? [], generation);
  const serverBranches = graph?.edges.filter(edge => edge.source === rootId && edge.relationship === "uses" && graph.nodes.some(node => node.id === edge.target && ["server", "mcp_server"].includes(node.entity_type))).length ?? 0;
  const pathAvailable = serverBranches > 0 && serverBranches <= 3;
  const exposureCount = graph ? new Set(graph.edges.filter(edge => edge.relationship === "hosted_on" && edge.source === rootId).map(edge => edge.target).concat(rootId)
    .filter(id => internetExposure(graph.nodes.find(node => node.id === id)?.attributes) === true)).size : 0;
  const identityCount = graph ? new Set(graph.edges.filter(edge => edge.target === rootId && edge.relationship === "can_access").map(edge => edge.source)).size : 0;
  const selectedEntry = entry === "identity" && graph?.edges.some(edge => edge.target === rootId && edge.relationship === "can_access") ? "identity" : "exposure";
  const flow = useMemo<{ nodes: Node<LineageNodeData>[]; edges: Edge[] } | null>(() => {
    if (!graph) return null;
    const filters = createExpandedGraphFilters();
    const base = buildUnifiedFlowGraph(graph, { layers: filters.layers, severity: null, agentName: null, vulnOnly: false, maxDepth: 32 });
    const incoming = base.nodes.filter(node => node.id !== rootId && base.edges.some(edge => edge.source === node.id && edge.target === rootId));
    const outgoing = base.nodes.filter(node => node.id !== rootId && !incoming.includes(node) && base.edges.some(edge => edge.source === rootId && edge.target === node.id));
    const ancestors = base.nodes.filter(node => !incoming.includes(node) && graph.edges.some(edge => edge.source === node.id && edge.relationship === "assumes" && incoming.some(parent => parent.id === edge.target)));
    const peers = base.nodes.filter(node => node.id !== rootId && !incoming.includes(node) && !outgoing.includes(node) && !ancestors.includes(node));
    // Put a shared host and its other workload on the same row below
    // the focus. Otherwise their direct link appears to pass through it.
    const shared = (neighbors || !pathAvailable) && !ancestors.length && !peers.length
      && incoming.length <= 3 && outgoing.length <= 2
      ? base.edges.find(edge => edge.data?.relationship === "hosts"
        && incoming.some(host => host.id === edge.source) && outgoing.some(peer => peer.id === edge.target)
        && base.edges.some(link => link.source === edge.source && link.target === rootId && link.data?.relationship === "hosts"))
      : undefined;
    const inputs = incoming.filter(node => node.id !== shared?.source);
    const inputOrigin = shared ? inputs.length - 1 : (inputs.length - 1) / 2;
    const showVerbs = Boolean(shared) && base.edges.length <= 5;
    const positionFor = (node: typeof base.nodes[number]) => {
      if (node.id === rootId) return { x: 360, y: 160 };
      if (node.id === shared?.source) return { x: 0, y: 350 };
      if (node.id === shared?.target) return { x: 720, y: 350 };
      if (ancestors.includes(node)) return { x: 0, y: -35 };
      if (inputs.includes(node)) return { x: 0, y: 160 + (inputs.indexOf(node) - inputOrigin) * 190 };
      if (outgoing.includes(node)) return { x: 720, y: shared ? 0 : outgoing.indexOf(node) * 190 };
      return { x: 360, y: 380 + peers.indexOf(node) * 190 };
    };
    const nodes = base.nodes.map(node => ({ ...node,
      position: positionFor(node),
      style: { ...node.style, width: 220, "--graph-node-name-scale": 1 },
      data: { ...node.data, semanticLayout: true, scopePorts: true, captionAbove: ancestors.includes(node), readingFocus: node.id === rootId,
      ...(() => {
        const record = records.get(node.id), full = record?.aggregate ?? (node.id === rootId ? aggregate : undefined);
        if (!full || (!neighbors && pathAvailable && !record?.finding_disclosure)) return {};
        const disclosure = !neighbors && pathAvailable ? record?.finding_disclosure : undefined;
        const shown = disclosure ? {...full, issue_count: disclosure.issue_count, severity_counts: disclosure.severity_counts} : full;
        return {findingAggregate: shown, soleFinding: disclosure?.sole_finding ?? undefined, onExploreFindings: () => onFindings(node.id, node.data.label, shown, disclosure?.exclude_node_ids)};
      })() } }));
    const positions = new Map(nodes.map(node => [node.id, node.position]));
    const edges = base.edges.map(edge => {
      const risk = edge.data?.relationship === "can_access";
      const port = shared ? (edge.target === shared.target ? 2 : 0) : outgoing.findIndex(node => node.id === edge.target);
      const color = risk ? "var(--graph-edge-risk)" : "var(--graph-edge-structure)";
      return { ...edge, type: "smoothstep",
      ...(typeof edge.markerEnd === "object" ? { markerEnd: { ...edge.markerEnd, color } } : {}),
      ...(typeof edge.markerStart === "object" ? { markerStart: { ...edge.markerStart, color } } : {}),
      ...(positions.get(edge.source)!.x > positions.get(edge.target)!.x ? { sourceHandle: "context", targetHandle: "context" } : {}),
      ...(edge.source === rootId && port >= 0 && outgoing.length <= 3 ? { sourceHandle: `scope-out-${port}` } : {}),
      ...(ancestors.some(node => node.id === edge.source) ? { sourceHandle: "context" } : {}),
      style: { ...edge.style, opacity: 1, strokeWidth: 2, stroke: color },
      data: { ...edge.data, directionEmphasis: true, labelVisibility: risk || showVerbs ? "show" : "auto", quietLabel: !risk && !showVerbs, directOverview: true } }; });
    if (!neighbors && pathAvailable) return agentPathGraph(graph, { nodes, edges }, rootId, onInspect, selectedEntry, () => setEntry("identity"));
    const context = withInternetAnchor(nodes, edges);
    return {
      nodes: context.nodes.map(node => node.id === INTERNET_ANCHOR_ID ? { ...node, position: { x: 360, y: -35 }, style: { width: 220 }, data: { ...node.data, semanticLayout: true } } : { ...node, data: { ...node.data, internetAnchored: context.nodes.length > nodes.length } }),
      edges: context.edges.map(edge => edge.data?.displayOnly ? { ...edge, targetHandle: "above", style: { ...edge.style, stroke: "var(--graph-edge-exposure)" }, data: { ...edge.data, directOverview: true, directionEmphasis: true, labelVisibility: "hide" } } : edge),
    };
  }, [graph, rootId, aggregate, onFindings, onInspect, records, neighbors, pathAvailable, selectedEntry]);
  // A scope or badge refresh replaces the controlled nodes. Retain their
  // dimensions so React Flow keeps the handles and edges between renders.
  // Folding findings changes the drawing only. Keep their asset badges,
  // original relationship list and selected snapshot available.
  const drawing = useMemo(() => {
    if (!flow || showFindings || narrow) return flow;
    return {
      nodes: flow.nodes.filter(node => node.type !== "findingGroupNode").map(node => node.data.readingFindingsGroup
        ? { ...node, data: { ...node.data, readingFindingsGroup: false } } : node),
      edges: flow.edges.filter(edge => edge.data?.relationship !== "finding_group"),
    };
  }, [flow, showFindings, narrow]);
  const measured = useDisplayNodeMeasurements(drawing?.nodes ?? []);
  if (error) return <div role="alert" className="p-4 text-sm">Recorded connections could not be loaded. <button className="underline" onClick={() => setRetry(n => n + 1)}>Retry connections</button></div>;
  if (!graph || !flow || !drawing) return <p role="status" className="p-4">Loading recorded connections…</p>;
  const labels = new Map(flow.nodes.map(node => [node.id, node.data.sampleOrigin ? "Sample workspace" : node.data.label]));
  const hasBranches = flow.nodes.some(node => node.type === "findingGroupNode");
  const findingNodes = flow.nodes.filter(node => !node.data.displayOnly && (node.data.findingAggregate?.issue_count ?? 0) > 0);
  const rootFinding = findingNodes.find(node => node.id === rootId);
  const visibleIds = new Map(flow.edges.filter(edge => !edge.data?.displayOnly).map(edge => [edge.id, edge]));
  const visibleEdges = (neighbors || !pathAvailable ? graph.edges : graph.edges.filter(edge => visibleIds.has(edge.id))).map(record => {
    const reading = visibleIds.get(record.id);
    return reading?.data?.inverseRecordedRelationship ? {...record, source: reading.source, target: reading.target, relationship: String(reading.data.relationship)} : record;
  });
  const scope = response && !neighbors && pathAvailable ? scopeBreadcrumb(response, flow.nodes.map(node => node.id)) : null;
  // A depth-limited walk can finish within budget while omitting reachable nodes.
  const coverage = response?.completeness;
  const partial = (response && "truncated" in response && response.truncated)
    || coverage?.complete === false || coverage?.truncated || coverage?.edges_truncated;
  const revision = response?.snapshot_generation ?? generation;
  const shown = new Set(visibleEdges.map(edge => edge.id));
  const omitted = response?.edges.some(edge => (edge.source === rootId || edge.target === rootId) && !shown.has(edge.id));
  const browse = !isStaticDemo() && revision && (partial || omitted);
  if (trace && investigating) return <GraphCredentialTrace trace={trace} partial={Boolean(partial)}
    scope={scope ?? scopeBreadcrumb(response!, [rootId])} onClose={() => { setInvestigating(false); requestAnimationFrame(() => trigger.current?.focus()); }} />;
  if (browse && direct) return <GraphDirectConnections rootId={rootId} scanId={scanId} generation={revision}
    label={labels.get(rootId) ?? rootId} onInspect={onInspect} onClose={() => setDirect(false)} />;
  const assetCount = flow.nodes.filter(node => !node.data.displayOnly).length;
  const connectionList = narrow || flow.nodes.length > 14 || ((neighbors || !pathAvailable) && (graph.nodes.length > 7 || graph.edges.length > 7 || flow.nodes.some(node => node.position.y > 400)));
  const sample = graph.nodes.some(node => node.id === rootId && node.attributes?.source === "bundled-first-run-sample");
  return <>
    {(sample || trace) && <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-outline bg-surface px-4 py-2">
    {sample &&
      <section aria-label="Sample workspace" className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs">
        <p className="text-ink-secondary"><strong className="text-foreground">Sample</strong> · Offline quickstart skips package vulnerability checks.</p>
        <details className="min-w-0">
          <summary className="cursor-pointer font-medium underline underline-offset-4">Scan your project</summary>
          <p className="mt-2">Stop the sample server. Run this from your repository root to query advisory services and save a private report and graph.</p>
          <code className="mt-1 block select-all whitespace-normal break-words">agent-bom quickstart --project . --run --open</code>
        </details>
      </section>}
    {trace && <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
      <button ref={trigger} type="button" onClick={() => setInvestigating(true)}
        className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800 focus-visible:outline-2 focus-visible:outline-offset-2">
        Trace credential exposure
      </button>
      <span className="text-xs text-ink-secondary">{trace.paths.length} of {trace.total} references traced · Static configuration</span>
    </div>}
    </div>}
    <div role="toolbar" aria-label="Agent connections view" className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-outline px-4 py-2">
      <div className="flex min-w-0 flex-[1_1_12rem] flex-wrap items-center gap-x-3 gap-y-1"><GraphScopeBreadcrumb label={scope} /><p className="text-xs text-ink-secondary">Showing {assetCount} assets · {visibleEdges.length} recorded connections{partial ? " · partial neighborhood" : ""}.</p></div>
      {browse && <button type="button" className="graph-page-action text-xs" onClick={() => setDirect(true)}>Browse direct connections</button>}
      {hasBranches && !connectionList && view === "graph" && <button type="button" className="graph-page-action text-xs"
        aria-expanded={showFindings} onClick={() => setShowFindings(value => !value)}>
        {showFindings ? "Collapse findings" : "Expand findings"}
      </button>}
      {!neighbors && pathAvailable && (exposureCount > 0 || identityCount > 0) && <div role="tablist" aria-label="Entry route" className="flex rounded-lg border border-outline p-0.5 text-xs">
        <button role="tab" aria-selected={selectedEntry === "exposure"} onClick={() => setEntry("exposure")} className={`rounded-md px-3 py-1.5 ${selectedEntry === "exposure" ? "bg-surface-elevated text-foreground" : "text-ink-secondary"}`}>{exposureCount ? `Internet (${exposureCount})` : "Capabilities"}</button>
        {graph.edges.some(edge => edge.target === rootId && edge.relationship === "can_access") && <button role="tab" aria-selected={selectedEntry === "identity"} onClick={() => setEntry("identity")} className={`rounded-md px-3 py-1.5 ${selectedEntry === "identity" ? "bg-surface-elevated text-foreground" : "text-ink-secondary"}`}>Identity ({identityCount})</button>}
      </div>}
      {!narrow && !connectionList && <div role="radiogroup" aria-label="View" className="flex rounded-lg border border-outline p-0.5 text-xs">
        {(["graph", "table"] as const).map(option => <button key={option} type="button" role="radio" aria-checked={view === option} onClick={() => setView(option)} className={`rounded-md px-3 py-1.5 ${view === option ? "bg-surface-elevated text-foreground" : "text-ink-secondary"}`}>{option === "graph" ? "Graph" : "Table"}</button>)}
      </div>}
      {!narrow && pathAvailable && <button className="text-xs underline underline-offset-4" aria-pressed={neighbors} onClick={() => setNeighbors(value => !value)}>{neighbors ? "Show path layout" : "Explore neighbours"}</button>}
      {!narrow && !connectionList && <button type="button" className="graph-page-action py-1.5 text-xs" aria-expanded={details} onClick={() => setDetails(value => !value)}>Details</button>}
    </div>
    {(narrow || connectionList) && <GraphScopeContext graph={response!} selected={graph} onInspect={onInspect}
      contextOpen={contextOpen} toolsOpen={toolsOpen} onContextToggle={() => setContextOpen(value => !value)} onToolsToggle={() => setToolsOpen(value => !value)} />}
    {connectionList ? <section data-testid="graph-agent-evidence" aria-label="Directed agent connections" className="px-4 py-3 text-sm">
      {rootFinding?.data.soleFinding && <p className="mb-1 font-medium [overflow-wrap:anywhere]">{rootFinding.data.soleFinding.label}</p>}
      {rootFinding && <button className="graph-page-action mb-3" onClick={rootFinding.data.onExploreFindings}>Open {rootFinding.data.findingAggregate!.issue_count} {rootFinding.data.findingAggregate!.issue_count === 1 ? "finding" : "findings"} for {labels.get(rootId)}</button>}
      <ul className="divide-y divide-outline">{visibleEdges.map(edge => <li key={edge.id} className="py-3" data-recorded-edge={edge.id}>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1"><button className="min-w-0 text-left font-medium underline underline-offset-4 [overflow-wrap:anywhere]" onClick={() => onInspect(edge.source, graph.nodes.find(node => node.id === edge.source)?.label ?? edge.source)}>{labels.get(edge.source)}</button>
          <span aria-label={edge.direction === "bidirectional" ? "bidirectional" : edge.direction === "directed" ? "directed" : "direction not recorded"}>{edge.direction === "bidirectional" ? "↔" : edge.direction === "directed" ? "→" : "—"}</span>
          <button className="min-w-0 text-left font-medium underline underline-offset-4 [overflow-wrap:anywhere]" onClick={() => onInspect(edge.target, labels.get(edge.target) ?? edge.target)}>{labels.get(edge.target)}</button></div>
        <p className="mt-1 text-xs text-ink-secondary">{edge.relationship.replaceAll("_", " ")} · {graphEdgeEvidence(edge.evidence ?? {}).label}</p>
      </li>)}</ul>
      <div className="flex flex-wrap gap-2 border-t border-outline pt-3">{findingNodes.filter(node => node.id !== rootId).map(node =>
        <div className="min-w-0" key={node.id}>
        {node.data.soleFinding && <p className="mb-1 font-medium [overflow-wrap:anywhere]">{node.data.soleFinding.label}</p>}
        <button className="graph-page-action text-xs" onClick={node.data.onExploreFindings}>{node.data.label} · {node.data.findingAggregate!.issue_count} {node.data.findingAggregate!.issue_count === 1 ? "finding" : "findings"}</button></div>)}</div>
    </section> : <div className="flex"><div className="min-w-0 flex-1">{view === "table" ? <GraphAgentRelationshipTable graph={graph} onInspect={onInspect} />
      : <ReactFlowProvider key={`${rootId}:${narrow}:${neighbors}:${selectedEntry}:${details}:${drawing.nodes.map(node => node.id).join("|")}`}><div ref={canvasRef} data-testid="graph-agent-evidence" data-layout={neighbors || !pathAvailable ? "neighborhood" : "path"} style={{ height: fittedCanvasHeight(Math.max(420, ...drawing.nodes.map(node => node.position.y + (neighbors || !pathAvailable ? 150 : 210))), room) }}>
      {room !== undefined && <GraphEdgeFocusBoundary><ReactFlow style={{ "--graph-node-label-size": "18px", "--graph-node-meta-size": "14px", "--graph-node-glyph-size": "76px", "--graph-node-icon-size": "36px" } as CSSProperties} nodes={measured.nodes} onNodesChange={measured.onNodesChange} edges={drawing.edges} nodeTypes={lineageNodeTypes} edgeTypes={relationshipEdgeTypes}
        fitView fitViewOptions={FIT} minZoom={0.35} nodesDraggable={false} nodesConnectable={false}
        proOptions={{ hideAttribution: true }} onNodeClick={(_, node) => { if (!node.data.displayOnly) onInspect(node.id, node.data.label); }}>
        <Background gap={20} size={1} /><LegibleFitControls className={CONTROLS_CLASS} floor={0.65} showInteractive={false} />
      </ReactFlow></GraphEdgeFocusBoundary>}
    </div></ReactFlowProvider>}</div>
      {details && <GraphAgentDetailsPanel scopeTotals={scopeTotals} onClose={() => setDetails(false)}>
        <GraphScopeContext graph={response!} selected={graph} onInspect={onInspect} toolsOpen={toolsOpen} onToolsToggle={() => setToolsOpen(value => !value)}
          empty="No shared MCP server, Internet exposure or tool control recorded for this scope." inset={false} />
      </GraphAgentDetailsPanel>}
    </div>}
  </>;
}
