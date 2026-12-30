"use client";

import { countLabel } from "@/lib/count-label";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useWheelZoomGate, WheelZoomHint } from "@/hooks/use-wheel-zoom-gate";
import type Sigma from "sigma";
import type { Edge, Node } from "@xyflow/react";
import { Sparkles } from "lucide-react";

import { GraphLegend } from "@/components/graph-chrome";
import { GraphTopRisks, RiskRank } from "@/components/graph-top-risks";
import { GraphTextAlternative } from "@/components/graph-text-alternative";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { useGraphCanvasPalette } from "@/lib/graph-canvas-theme";
import type { LegendItem } from "@/lib/graph-utils";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import {
  registerGraphPresentationKey,
  type GraphPresentationScope,
} from "@/lib/graph-presentation";
import {
  readSigmaCameraPresentation,
  sanitizeSigmaCameraState,
  sigmaCameraStorageKey,
  writeSigmaCameraPresentation,
  type SigmaCameraState,
} from "@/lib/sigma-camera-presentation";
import { placeOverlay, type OverlayBox } from "@/lib/sigma-overlay-layout";
import type { UnifiedGraphFlowFilters } from "@/lib/unified-graph-flow";
import { useCaptureMode } from "@/lib/use-capture-mode";
import {
  LARGE_GRAPH_OVERVIEW_MAX_RENDERED_EDGES,
  LARGE_GRAPH_OVERVIEW_MAX_RENDERED_NODES,
} from "@/lib/large-graph-overview";
import {
  buildSigmaGraphOverviewModel,
  buildSigmaGraphOverviewModelFromUnifiedGraph,
  type SigmaGraphOverviewModel,
  type SigmaEdgeAttributes,
  type SigmaNodeAttributes,
} from "@/lib/sigma-graph-overview";
import { readableNodeId } from "@/lib/node-id-tail";


type SigmaGraphOverviewProps = {
  legendItems: LegendItem[];
  embedded?: boolean;
  onNodeSelect?: (nodeId: string) => void;
  selectedId?: string | null;
  onClearSelection?: () => void;
  presentationScope?: GraphPresentationScope;
  presentationEnabled?: boolean;
} & (
  {
    nodes: Node<LineageNodeData>[];
    edges: Edge[];
    graph?: never;
    filters?: never;
  }
  | {
      graph: UnifiedGraphData;
      filters?: UnifiedGraphFlowFilters;
      nodes?: never;
      edges?: never;
    }
);

const FOCUS_SETTLE_MS = 900;

/** Frames an asset with what it connects to. Instant, so it respects reduced motion and leaves later panning alone. */
function fitConnections(renderer: Sigma<SigmaNodeAttributes, SigmaEdgeAttributes>, graph: SigmaGraphOverviewModel["graph"], id: string) {
  if (!graph.hasNode(id)) return;
  const points = [id, ...graph.neighbors(id)].map(item => renderer.getNodeDisplayData(item)).filter((point): point is NonNullable<typeof point> => Boolean(point));
  if (!points.length) return;
  const xs = points.map(p => p.x), ys = points.map(p => p.y);
  const left = Math.min(...xs), right = Math.max(...xs), bottom = Math.min(...ys), top = Math.max(...ys);
  const { width, height } = renderer.getDimensions();
  const shortest = Math.min(width, height);
  const ratio = Math.max((right - left) * shortest / width, (top - bottom) * shortest / height, 0.2) * 1.4;
  renderer.getCamera().setState({ x: (left + right) / 2, y: (bottom + top) / 2, angle: 0, ratio });
}

function browserStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function SigmaGraphOverview({
  graph,
  filters,
  nodes,
  edges,
  legendItems,
  embedded = false,
  onNodeSelect,
  selectedId,
  onClearSelection,
  presentationScope,
  presentationEnabled = true,
}: SigmaGraphOverviewProps) {
  const captureMode = useCaptureMode();
  const [groupQuery, setGroupQuery] = useState("");
  const [assetQuery, setAssetQuery] = useState("");
  const [grouping, setGrouping] = useState<"type" | "environment">("type");
  const [scopeSelection, setScopeSelection] = useState<{ snapshot: string; key: string } | null>(null);
  const scopeControlsRef = useRef<HTMLDetailsElement | null>(null);
  const controlsRef = useRef<HTMLDetailsElement | null>(null);
  const groupEdgesRef = useRef<SVGSVGElement | null>(null);
  const groupLabelsRef = useRef<HTMLDivElement | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const riskPinsRef = useRef<HTMLDivElement | null>(null);
  const palette = useGraphCanvasPalette();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rendererRef = useRef<Sigma<SigmaNodeAttributes, SigmaEdgeAttributes> | null>(null);
  const selectedNodeIdRef = useRef<string | null>(null);
  const requestedFocusRef = useRef<{ id: string; until: number; withConnections: boolean } | null>(null);
  const onNodeSelectRef = useRef<SigmaGraphOverviewProps["onNodeSelect"]>(onNodeSelect);
  const [localSelectedId, setSelectedNodeId] = useState<string | null>(null);
  const selectedNodeId = selectedId === undefined ? localSelectedId : selectedId;
  const onClearRef = useRef(onClearSelection);
  const neighborsRef = useRef(new Set<string>());
  const [renderError, setRenderError] = useState<string | null>(null);
  const wheelGate = useWheelZoomGate();
  useEffect(() => { rendererRef.current?.setSetting("enableCameraZooming", wheelGate.armed); }, [wheelGate.armed]);
  const hasPresentationScope = presentationScope !== undefined;
  const presentationTenantId = presentationScope?.tenantId ?? "";
  const presentationSubject = presentationScope?.subject ?? "";
  const presentationSnapshotId = presentationScope?.snapshotId ?? "";
  const scopeKey = scopeSelection?.snapshot === presentationSnapshotId ? scopeSelection.key : null;
  const presentationLens = presentationScope?.lens ?? "";
  const presentationFilterScope = presentationScope?.scope ?? "";
  const cameraStorageKey = useMemo(
    () => hasPresentationScope
      ? sigmaCameraStorageKey({
          tenantId: presentationTenantId,
          subject: presentationSubject,
          snapshotId: presentationSnapshotId,
          lens: presentationLens,
          scope: `${grouping === "type" ? presentationFilterScope : `${presentationFilterScope}:grouping=environment`}${scopeKey ? `:cluster=${scopeKey}` : ""}`,
        })
      : null,
    [
      hasPresentationScope,
      presentationFilterScope,
      presentationLens,
      presentationSnapshotId,
      presentationSubject,
      presentationTenantId,
      grouping,
      scopeKey,
    ],
  );
  const cameraOwner = useMemo(
    () => hasPresentationScope
      ? { tenantId: presentationTenantId, subject: presentationSubject }
      : null,
    [hasPresentationScope, presentationSubject, presentationTenantId],
  );
  const cameraPersistenceEnabled = Boolean(
    presentationEnabled && cameraOwner && cameraStorageKey && !captureMode,
  );
  const model = useMemo(
    () =>
      graph
        ? buildSigmaGraphOverviewModelFromUnifiedGraph(graph, filters, grouping, scopeKey)
        : buildSigmaGraphOverviewModel(nodes, edges, grouping, scopeKey),
    [edges, filters, graph, nodes, grouping, scopeKey],
  );
  const enterScope = (key: string | null) => {
    if (scopeControlsRef.current) scopeControlsRef.current.open = false;
    const camera = rendererRef.current?.getCamera().getState();
    if (camera && cameraPersistenceEnabled && cameraStorageKey && cameraOwner) {
      registerGraphPresentationKey(browserStorage(), cameraOwner, cameraStorageKey);
      writeSigmaCameraPresentation(browserStorage(), cameraStorageKey, camera);
    }
    setScopeSelection(key ? { snapshot: presentationSnapshotId, key } : null);
    setSelectedNodeId(null);
    onClearSelection?.();
  };
  const currentModel = useRef(model);
  const currentCameraKey = useRef(cameraStorageKey);
  useEffect(() => {
    currentModel.current = model;
    const scopeChanged = currentCameraKey.current !== cameraStorageKey;
    currentCameraKey.current = cameraStorageKey;
    const renderer = rendererRef.current;
    if (!renderer) return;
    renderer.setGraph(model.graph);
    if (!scopeChanged) return;
    const saved = cameraPersistenceEnabled && cameraStorageKey
      ? readSigmaCameraPresentation(browserStorage(), cameraStorageKey) : null;
    renderer.getCamera().setState(saved ?? { x: 0.5, y: 0.5, angle: 0, ratio: 1.05 });
  }, [model, cameraStorageKey, cameraPersistenceEnabled]);
  const groupByKey = new Map(model.groups.map(group => [group.key, group]));
  const overviewConnections = model.connections.filter(edge => groupByKey.has(edge.source) && groupByKey.has(edge.target)).slice(0, 12);
  const isBudgeted = model.overview.omittedNodeCount > 0 || model.overview.omittedEdgeCount > 0;
  const frameRequestedNode = useCallback(() => {
    const requested = requestedFocusRef.current;
    const renderer = rendererRef.current;
    if (!requested || !renderer) return;
    // The inspector opening resizes the stage after selection, so keep a request alive through that resize.
    if (performance.now() > requested.until) { requestedFocusRef.current = null; return; }
    const position = renderer.getNodeDisplayData(requested.id);
    if (!position) { requestedFocusRef.current = null; return; }
    if (requested.withConnections) { fitConnections(renderer, currentModel.current.graph, requested.id); return; }
    // Instant framing respects reduced motion and leaves subsequent manual pan alone.
    renderer.getCamera().setState({ x: position.x, y: position.y, ratio: Math.min(renderer.getCamera().getState().ratio, 0.3) });
  }, []);
  const selectDisplayedNode = (id: string, withConnections = false) => {
    requestedFocusRef.current = { id, until: performance.now() + FOCUS_SETTLE_MS, withConnections };
    setSelectedNodeId(id);
    if (controlsRef.current) controlsRef.current.open = false;
    onNodeSelectRef.current?.(id);
    // Selection can resize the canvas or replace its renderer; use the current one.
    window.requestAnimationFrame(frameRequestedNode);
  };


  useEffect(() => {
    const valid = selectedNodeId !== null && model.graph.hasNode(selectedNodeId);
    selectedNodeIdRef.current = valid ? selectedNodeId : null;
    neighborsRef.current = new Set(valid ? model.graph.neighbors(selectedNodeId) : []);
    rendererRef.current?.refresh();
  }, [selectedNodeId, model]);

  useEffect(() => {
    onNodeSelectRef.current = onNodeSelect;
    onClearRef.current = onClearSelection;
  }, [onNodeSelect, onClearSelection]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    let renderer: Sigma<SigmaNodeAttributes, SigmaEdgeAttributes> | null = null;
    let alive = true;
    let pendingCamera: { key: string; camera: SigmaCameraState } | null = null;
    let persistTimer: number | null = null;
    let resizeObserver: ResizeObserver | null = null;

    const storage = cameraPersistenceEnabled ? browserStorage() : null;
    const flushCamera = () => {
      if (!cameraOwner || !pendingCamera) return;
      registerGraphPresentationKey(storage, cameraOwner, pendingCamera.key);
      writeSigmaCameraPresentation(storage, pendingCamera.key, pendingCamera.camera);
      pendingCamera = null;
      persistTimer = null;
    };

    const start = async () => {
      try {
        const { default: SigmaRenderer } = await import("sigma");
        if (!alive || !containerRef.current) return;
        renderer = new SigmaRenderer(currentModel.current.graph, container, {
          allowInvalidContainer: true,
          autoCenter: true,
          // Map convention: a plain wheel scrolls the page; Ctrl/⌘ + wheel or a
          // pinch zooms (see useWheelZoomGate). A click never captures the wheel.
          enableCameraZooming: false,
          autoRescale: true,
          defaultEdgeColor: palette.defaultEdge,
          defaultNodeColor: palette.defaultNode,
          enableEdgeEvents: false,
          hideEdgesOnMove: true,
          hideLabelsOnMove: true,
          itemSizesReference: "screen",
          labelColor: { color: palette.label },
          // Label level-of-detail. The grid keeps at most a handful of labels
          // per cell so they never overlap into a smear; the size threshold
          // surfaces the largest / highest-signal nodes first and lets the rest
          // appear as the user zooms in (rendered size grows) or hovers a node.
          labelDensity: 0.08,
          labelFont: "Inter, ui-sans-serif, system-ui, sans-serif",
          labelGridCellSize: 170,
          labelRenderedSizeThreshold: 4.5,
          labelSize: 11,
          minCameraRatio: 0.04,
          maxCameraRatio: 4,
          minEdgeThickness: 0.35,
          renderEdgeLabels: false,
          renderLabels: true,
          stagePadding: 52,
          zIndex: true,
          nodeReducer: (node, data) => {
            const selected = selectedNodeIdRef.current === node;
            const neighbor = neighborsRef.current.has(node);
            const dimmedBySelection = selectedNodeIdRef.current !== null && !selected && !neighbor;
            return {
              ...data,
              color: selected ? palette.selected : data.color,
              forceLabel: selected,
              // A top risk carries its name on a pin; a canvas label would print it twice.
              label: dimmedBySelection || (data.topRisk && !selected) ? "" : data.label,
              // Parent focus marks unrelated nodes hidden; retain them as faded context here.
              hidden: selectedNodeIdRef.current ? false : data.hidden,
              highlighted: selected,
              size: selected ? 7 : data.topRisk || neighbor ? 6 : currentModel.current.overview.nodes.length > 500 ? 3.2 : 4.2,
              zIndex: selected ? 4 : data.zIndex,
              ...(dimmedBySelection ? { color: palette.stage, size: 0.5 } : {}),
            };
          },
          edgeReducer: (_edge, data) => {
            const selected = selectedNodeIdRef.current;
            const selectedEdge = selected
              ? currentModel.current.graph.source(_edge) === selected || currentModel.current.graph.target(_edge) === selected
              : false;
            return {
              ...data,
              color: palette.defaultEdge,
              hidden: !selectedEdge,
              size: 1.4,
              zIndex: selectedEdge ? 3 : data.zIndex,
            };
          },
        });
        // Sigma's hover bubble is white in both themes; use dark text inside it.
        const drawHover = renderer.getSetting("defaultDrawNodeHover");
        renderer.setSetting("defaultDrawNodeHover", (context, data, settings) =>
          drawHover(context, data, { ...settings, labelColor: { color: palette.hoverLabel } }),
        );
        rendererRef.current = renderer;
        const positionGroupLabels = () => {
          if (!renderer || !groupLabelsRef.current) return;
          const activeRenderer = renderer;
          const dimensions = activeRenderer.getDimensions();
          const model = currentModel.current;
          const drawnGroups = new Map(model.groups.map(group => [group.key, group]));
          model.connections.filter(edge => drawnGroups.has(edge.source) && drawnGroups.has(edge.target)).slice(0, 12).forEach((edge, index) => {
            const line = groupEdgesRef.current?.children[index] as SVGLineElement | undefined;
            if (!line) return;
            const source = drawnGroups.get(edge.source)!, target = drawnGroups.get(edge.target)!;
            const from = activeRenderer.graphToViewport({ x: source.x, y: source.centerY });
            const to = activeRenderer.graphToViewport({ x: target.x, y: target.centerY });
            line.setAttribute("x1", String(from.x)); line.setAttribute("y1", String(from.y));
            line.setAttribute("x2", String(to.x)); line.setAttribute("y2", String(to.y));
          });
          const placed: OverlayBox[] = [];
          // The legend and asset-type controls sit in the top band of the stage.
          const stage = { width: dimensions.width, height: dimensions.height - (dimensions.width < 600 ? 60 : 32), top: 52 };
          const toBox = (x: number, y: number, width: number, height: number): OverlayBox => ({ left: x, top: y, right: x + width, bottom: y + height });
          // Named risks claim their space first; a group count can move or wait for zoom, these are the first reading.
          model.overview.topRisks.forEach((risk, index) => {
            const pin = riskPinsRef.current?.children[index] as HTMLElement | undefined;
            if (!pin) return;
            const point = model.graph.hasNode(risk.id) ? activeRenderer.graphToViewport({ x: model.graph.getNodeAttribute(risk.id, "x"), y: model.graph.getNodeAttribute(risk.id, "y") }) : null;
            const width = pin.offsetWidth || 170, height = pin.offsetHeight || 26;
            // A long, truncated prefix cannot distinguish similarly named assets.
            // Keep their numbered markers on the dots and the full names in the list.
            const compact = width < 40;
            const box = point && placeOverlay([
              ...(compact ? [toBox(point.x - width / 2, point.y - height / 2, width, height)] : []),
              toBox(point.x - width / 2, point.y - height - 10, width, height), toBox(point.x - width / 2, point.y + 10, width, height),
              toBox(point.x + 10, point.y - height / 2, width, height), toBox(point.x - width - 10, point.y - height / 2, width, height),
            ], placed, stage);
            pin.style.visibility = box ? "visible" : "hidden";
            if (box) pin.style.transform = `translate(${box.left}px, ${box.top}px)`;
          });
          model.groups.forEach((group, index) => {
            const label = groupLabelsRef.current?.children[index] as HTMLElement | undefined;
            if (!label) return;
            const position = activeRenderer.graphToViewport({ x: group.x, y: group.centerY });
            const beside = activeRenderer.graphToViewport({ x: group.x + 120, y: group.y });
            // Sit the label above its cloud; centred on it, the label hid the assets it counts.
            const radius = group.y - 36 - group.centerY;
            const edges = [group.centerY - radius, group.centerY + radius].map(y => activeRenderer.graphToViewport({ x: group.x, y }).y);
            const x = Math.max(80, Math.min(dimensions.width - 80, position.x));
            // Above the cloud first, then below it when another label already sits there.
            const roomy = model.groups.length <= 8 || Math.abs(beside.x - position.x) >= 65;
            const onStage = position.x >= 0 && position.y >= 0 && position.x <= dimensions.width && position.y <= dimensions.height;
            const box = roomy && onStage ? placeOverlay([toBox(x - 70, Math.min(...edges) - 40, 140, 44), toBox(x - 70, Math.max(...edges) + 6, 140, 44)], placed, stage) : null;
            label.style.display = box ? "block" : "none";
            if (box) label.style.transform = `translate(${x}px, ${box.top}px) translateX(-50%)`;
          });
        };
        // Sigma only tracks window resizes; the inspector and rail change this stage on their own.
        if (typeof ResizeObserver === "function") {
          resizeObserver = new ResizeObserver(() => {
            renderer?.resize();
            renderer?.refresh();
            frameRequestedNode();
          });
          resizeObserver.observe(container);
        }
        renderer.on("afterRender", positionGroupLabels);
        renderer.on("clickNode", ({ node }) => {
          requestedFocusRef.current = null;
          setSelectedNodeId(node);
          onNodeSelectRef.current?.(node);
        });
        renderer.on("clickStage", () => {
          requestedFocusRef.current = null;
          setSelectedNodeId(null);
          onClearRef.current?.();
        });
        const camera = renderer.getCamera();
        const savedCamera = cameraPersistenceEnabled && currentCameraKey.current
          ? readSigmaCameraPresentation(storage, currentCameraKey.current)
          : null;
        // Sigma's constructor performs its normal fit/centering. A valid saved
        // camera takes precedence over that one-shot default; absent or invalid
        // state gets the established overview framing.
        camera.setState(savedCamera ?? { ratio: 1.05 });
        if (cameraPersistenceEnabled) {
          camera.on("updated", (state) => {
            const sanitized = sanitizeSigmaCameraState(state);
            if (!sanitized) return;
            const key = currentCameraKey.current;
            if (!key) return;
            if (pendingCamera && pendingCamera.key !== key) flushCamera();
            pendingCamera = { key, camera: sanitized };

            if (persistTimer === null) {
              // Camera updates fire continuously while panning. Throttle the
              // synchronous localStorage write while retaining the latest frame.
              persistTimer = window.setTimeout(flushCamera, 80);
            }
          });
        }
        renderer.refresh();
        frameRequestedNode();
        setRenderError(null);
      } catch (error) {
        if (!alive) return;
        setRenderError(error instanceof Error ? error.message : "WebGL graph renderer failed to initialize.");
      }
    };

    void start();

    return () => {
      alive = false;
      if (persistTimer !== null) window.clearTimeout(persistTimer);
      flushCamera();
      resizeObserver?.disconnect();
      renderer?.kill();
      rendererRef.current = null;
      container.replaceChildren();
    };
  }, [cameraOwner, cameraPersistenceEnabled, palette, frameRequestedNode]);

  const focused = selectedNodeId && model.graph.hasNode(selectedNodeId) ? selectedNodeId : null;
  const { credentials, serverReferences, referenceNames, referenceServers } = model.summary;
  const neighbors = focused ? model.graph.neighbors(focused).filter((id) => id !== focused) : [];

  return (
    <div
      className={`flex h-full flex-col overflow-hidden bg-background ${
        embedded
          ? "min-h-0"
          : "min-h-[72vh] rounded-xl border border-outline shadow-2xl shadow-black/30"
      }`}
      data-testid="sigma-graph-overview"
    >
      <div className="estate-toolbar">
        <span className="estate-title">
          <Sparkles className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-300" />
          Estate map
        </span>
        <span>
          Displayed: {model.overview.nodes.length.toLocaleString()}/{model.overview.sourceNodeCount.toLocaleString()} nodes · {" "}
          {model.overview.edges.length.toLocaleString()}/{model.overview.sourceEdgeCount.toLocaleString()} available connections.
        </span>
        {isBudgeted && <details className="relative">
          <summary className="cursor-pointer">Partial overview</summary>
          <p className="estate-popover">Only a subset fits on the map. Search or filter to inspect other assets.</p>
        </details>}
        <details className="relative">
          <summary className="cursor-pointer">Graph summary</summary>
          <div className="estate-popover">
            <p>{model.summary.topRelationships.map(item => `${item.relationship.replace(/_/g, " ")}: ${item.count}`).join(" · ")}</p>
            <p className="mt-2">{model.summary.findings.toLocaleString()} findings · {model.summary.criticalFindings.toLocaleString()} critical · {countLabel(credentials, "credential record")} · {model.summary.tools.toLocaleString()} tools</p>
            {serverReferences > 0 && <p className="mt-2">{countLabel(serverReferences, "reference")} · {countLabel(referenceNames, "distinct name")} across {countLabel(referenceServers, "server")}. Each name counts once per server. References alone do not establish use or disclosure.</p>}
          </div>
        </details>
        <details ref={controlsRef} className="relative">
          <summary className="cursor-pointer">Map controls</summary>
          <div className="estate-popover">
            <label className="flex flex-col gap-1">Find a displayed asset
              <input value={assetQuery} onChange={(event) => setAssetQuery(event.target.value)} className="estate-input" placeholder="Name or exact ID" />
            </label>
            {assetQuery.trim() && <ul className="mt-2 max-h-36 overflow-y-auto">
              {model.overview.nodes.filter((node) => `${node.id} ${node.label}`.toLowerCase().includes(assetQuery.trim().toLowerCase())).slice(0, 10).map((node) => <li key={node.id}><button type="button" className="break-all py-1 text-left text-sky-700 dark:text-sky-300" onClick={() => selectDisplayedNode(node.id)}>{node.label} · {node.id}</button></li>)}
              <li className="mt-1 text-ink-tertiary">Up to 10 matches from displayed assets. Use graph search for broader coverage.</li>
            </ul>}
            <label className="mt-2 flex items-center gap-2">Group displayed assets by
              <select aria-label="Map grouping" value={grouping} onChange={(event) => { enterScope(null); setGrouping(event.target.value as "type" | "environment"); }} className="estate-input">
                <option value="type">Asset type</option><option value="environment">Environment</option>
              </select>
            </label>
          </div>
        </details>
        {scopeKey && <button type="button" className="graph-chip-neutral" onClick={() => enterScope(null)}>Back to all groups</button>}
        <button type="button" className="estate-fit" onClick={() => rendererRef.current?.getCamera().setState({ x: 0.5, y: 0.5, angle: 0, ratio: 1.05 })}>Fit map</button>
      </div>

      {focused && <div className="border-b border-outline bg-surface px-3 py-2 text-xs" aria-label="Focused graph asset">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="min-w-0 break-words"><strong>{model.graph.getNodeAttribute(focused, "label")}</strong> · {neighbors.length} connected assets in this displayed graph</p>
          <button type="button" className="graph-chip-neutral" onClick={() => {
            if (rendererRef.current) fitConnections(rendererRef.current, model.graph, focused);
          }}>Fit connections</button>
          <button type="button" className="graph-chip-neutral" onClick={() => { requestedFocusRef.current = null; setSelectedNodeId(null); onClearSelection?.(); }}>Clear focus</button>
        </div>
        <details className="mt-2">
          <summary className="cursor-pointer">Explore connected assets</summary>
          <p className="my-2 text-ink-secondary">Recorded connections, not proof of authorized access or execution. Open an asset’s details to inspect evidence or expand beyond this view.</p>
          <ul className="max-h-40 space-y-1 overflow-y-auto">
            {neighbors.slice(0, 12).map((id) => <li key={id}><button type="button" className="text-sky-700 underline dark:text-sky-300" title={readableNodeId(id)} onClick={() => selectDisplayedNode(id)}>{model.graph.getNodeAttribute(id, "label")} <span className="text-ink-secondary">({model.graph.getNodeAttribute(id, "nodeType")})</span></button></li>)}
          </ul>
          {neighbors.length > 12 && <p>Showing 12 of {neighbors.length} connected assets. Use the details panel to investigate further.</p>}
          {neighbors.length === 0 && <p>No connected assets are present in this displayed scope.</p>}
        </details>
      </div>}
      <div className="flex min-h-0 flex-1 max-sm:flex-col">
      {!focused && <GraphTopRisks onPreview={setPreview} risks={model.overview.topRisks} loaded={model.overview.sourceNodeCount} onSelect={id => selectDisplayedNode(id, true)} />}
      <div className="estate-stage" {...wheelGate.handlers}>
        <WheelZoomHint visible={wheelGate.hintVisible} />
        <div
          ref={containerRef}
          className="h-full min-h-[20rem] w-full"
          role="img"
          aria-label="WebGL security graph overview"
          aria-describedby="sigma-graph-overview-text"
          data-testid="sigma-graph-overview-canvas"
        />
        {!focused && <p className="estate-purpose">Dots show assets{model.overview.topRisks.length > 0 && " · Pins rank risk"}{overviewConnections.length > 0 && " · Dashes link groups"}</p>}
        {!focused && <svg ref={groupEdgesRef} className="pointer-events-none absolute inset-0 h-full w-full text-ink-tertiary" aria-hidden="true">
          {overviewConnections.map(edge => <line key={`${edge.source}:${edge.target}`} stroke="currentColor" strokeOpacity="0.55" strokeWidth="1.25" strokeDasharray="4 5"><title>{countLabel(edge.count, "recorded relationship")} between groups</title></line>)}
        </svg>}
        <div ref={riskPinsRef} hidden={Boolean(focused)} className="pointer-events-none absolute inset-0 z-[1] overflow-hidden">
          {model.overview.topRisks.map((risk, index) => <button type="button" key={risk.id} data-testid="graph-risk-pin" title={risk.label}
            onClick={() => selectDisplayedNode(risk.id, true)} data-preview={preview === risk.id} data-compact={risk.label.length > 20 || model.overview.topRisks.filter(other => other.nodeType === risk.nodeType).length > 2}
            style={{ visibility: "hidden" }} className="estate-pin">
            <RiskRank rank={index + 1} severity={risk.severity} />
            <span className="truncate">{risk.label}</span>
          </button>)}
        </div>
        <div ref={groupLabelsRef} hidden={Boolean(focused)} className="estate-groups">
          {model.groups.map(group => {
            const credential = grouping === "type" && group.label === "credential";
            const refs = credential && serverReferences === credentials;
            const label = credential ? (refs ? "Credentials" : "Credential records") : group.label.replace(/([a-z])([A-Z])/g, "$1 $2");
            return <button type="button" key={group.key} onClick={() => enterScope(group.key)} className="estate-group">
              {label}
              <span className="block text-ink-secondary">{group.count !== group.loadedCount
                ? `${group.count.toLocaleString()} of ${group.loadedCount.toLocaleString()} shown`
                : refs ? `${countLabel(group.count, "ref")} · ${countLabel(referenceNames, "name")}` : group.count.toLocaleString()}</span>
            </button>;
          })}
        </div>
        {model.scopes.length > 0 && <details ref={scopeControlsRef} className="estate-scopes">
          <summary className="cursor-pointer">{grouping === "environment" ? "Environment groups" : "Asset types"} ({model.scopes.length})</summary>
          <p className="my-2 text-ink-secondary">{grouping === "environment" ? "Grouped by recorded provider, account and environment. Unknown fields stay unknown." : "Grouped by asset type. Proximity is a layout choice, not an access relationship."}</p>
          <input aria-label="Find a group" className="mb-2 w-full rounded border border-outline bg-background p-1" value={groupQuery} onChange={event => setGroupQuery(event.target.value)} placeholder="Filter groups" />
          <ul className="max-h-40 overflow-y-auto">{model.scopes.filter(group => group.label.toLowerCase().includes(groupQuery.toLowerCase())).slice(0, 20).map((group) => <li key={group.key}><button type="button" className="min-h-9 break-words py-1 text-left underline" onClick={() => enterScope(group.key)}>{group.label} · {group.count} loaded</button></li>)}</ul>
          <p className="mt-1 text-ink-secondary">Up to 20 matching groups from loaded evidence.</p>
          {!scopeKey && <details className="mt-2"><summary>Between groups ({model.connections.length})</summary><p>Dashed lines summarize recorded relationships, not proven access. {overviewConnections.length} group pairs shown.</p><ul className="max-h-32 overflow-y-auto">{overviewConnections.map(edge => <li key={`${edge.source}:${edge.target}`} className="mt-2">{groupByKey.get(edge.source)!.label} → {groupByKey.get(edge.target)!.label}: {edge.count}</li>)}</ul></details>}
        </details>}
        <GraphTextAlternative
          id="sigma-graph-overview-text"
          renderer="Estate map"
          model={model.overview}
          summary={model.summary}
        />
        {renderError && (
          <div className="estate-failure">
            WebGL renderer unavailable: {renderError}
          </div>
        )}
        <div className="estate-legend">
          <details className="estate-legend-box">
            <summary className="estate-key">
              Legend
            </summary>
            <div className="mt-2">
              <GraphLegend items={legendItems.filter((item) => item.kind !== "badge")} embedded />
            </div>
          </details>
        </div>
        {!captureMode && !focused && (
        <div className="estate-guide">
          Select an asset to reveal its connections.
          <span className="sr-only">
            Maximum overview draw budget is {LARGE_GRAPH_OVERVIEW_MAX_RENDERED_NODES.toLocaleString()} nodes and{" "}
            {LARGE_GRAPH_OVERVIEW_MAX_RENDERED_EDGES.toLocaleString()} edges.
          </span>
        </div>
        )}
      </div>
      </div>
    </div>
  );
}
