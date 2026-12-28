"use client";

import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Panel, getViewportForBounds, useNodesInitialized, useReactFlow, useStore, type Node, type FitViewOptions, type Rect } from "@xyflow/react";
import { CONTROLS_RESERVE, GRAPH_FIT_MAX_ZOOM, recordFittedZoom, GRAPH_LEGIBLE_FIT_ZOOM, GRAPH_PHONE_FOCUS_MIN_ZOOM, graphAdaptiveFrame, legibleFitZoom } from "@/lib/graph-adaptive-frame";
import { graphInspectorTargets } from "@/lib/graph-inspector-framing";
import { readableNodeId } from "@/lib/node-id-tail";

/** A short primary path should open with its surroundings in view, not as two oversized cards. */
const PRIMARY_PATH_MAX_ZOOM = 0.7;
const PRIMARY_PATH_TOP_MARGIN = 24;
const PRIMARY_PATH_LEFT_MARGIN = 24;
const FIT_WAIT_MS = 600;
/** The node navigator under a phone's canvas stays on the same screen as it. */
const PHONE_NAVIGATOR_HEIGHT = 60;
const PHONE_INSET = 52;

/** Fit measured compact contexts after a docked inspector changes canvas width.
 * Only geometry changes trigger a fit; hover and evidence updates do not. */
export function GraphCanvasAutoFit({ enabled, layoutKey, anchorId, inspector, preserveViewport, onLayoutAspect, onWholeFit, navigationIds, navigationMount, padding = 0.08, boundedPreview = false, fitInWindow = false, primaryIds, primaryZoom }: {
  /** Whether the whole graph frames at a legible zoom on this canvas; a caller may then choose another entry view. */
  onWholeFit?: ((fits: boolean) => void) | undefined;
  /** Opens the path at this exact zoom, for maps read by full cards rather than a short path. */
  primaryZoom?: number | undefined;
  boundedPreview?: boolean;
  /** A bounded preview may fit the window at a closer zoom instead of growing the page. */
  fitInWindow?: boolean;
  /** The reading path to frame when the whole graph cannot be legible, in reading order. */
  primaryIds?: string[] | undefined;
  padding?: number;
  navigationMount?: HTMLElement | null | undefined;
  navigationIds?: string[] | undefined;
  enabled: boolean;
  layoutKey: string;
  anchorId?: string | null | undefined;
  inspector: boolean;
  preserveViewport: boolean;
  onLayoutAspect: (aspect: number) => void;
}) {
  const initialized = useNodesInitialized();
  const width = useStore(state => state.width);
  const height = useStore(state => state.height);
  const canvas = useStore(state => state.domNode);
  const { fitView, getNodes, getNodesBounds, getEdges, getViewport, setViewport } = useReactFlow();
  const [windowHeight, setWindowHeight] = useState(0);
  const [spaceAbove, setSpaceAbove] = useState(0);
  const lastAutoFitKey = useRef<string | null>(null);
  // Compared by content: a new array with the same path must not restart the fit or undo the operator's zoom.
  const primaryPathKey = primaryIds?.join("\n") ?? "";
  useEffect(() => {
    const resize = () => setWindowHeight(window.innerHeight);
    resize();
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, []);
  useEffect(() => {
    const frame = canvas?.closest<HTMLElement>("[data-graph-adaptive-frame]");
    if (!frame) return;
    // Clicking a control can scroll the document before its resize is measured.
    // Use a stable document offset so returning to the top does not clip the canvas.
    const measure = () => {
      const notice = frame.closest("main")?.querySelector<HTMLElement>('[aria-label="Saved snapshot updates"]');
      const noticeStyle = notice ? getComputedStyle(notice) : null;
      const noticeSpace = notice
        ? notice.getBoundingClientRect().height + (parseFloat(noticeStyle!.marginTop) || 0) + (parseFloat(noticeStyle!.marginBottom) || 0)
        : 0;
      // A late frame/control resize can arrive after a passive notice appears.
      // Exclude its space too, so it cannot change height, layout or camera.
      setSpaceAbove(Math.max(0, frame.getBoundingClientRect().top + window.scrollY - noticeSpace));
    };
    // Deliberate view controls change usable space. A new-snapshot notice
    // must not move the operator's pinned camera, so do not observe all chrome.
    const observer = new ResizeObserver(measure);
    observer.observe(frame);
    const controls = frame.closest("main")?.querySelector('[data-testid="graph-view-controls"]');
    if (controls) observer.observe(controls);
    measure();
    return () => observer.disconnect();
  }, [canvas, layoutKey]);
  useEffect(() => {
    if (!enabled || !initialized || !width || !height || !windowHeight) return;
    const frameElement = canvas?.closest<HTMLElement>("[data-graph-adaptive-frame]");
    if (!frameElement) return;
    // React Flow briefly restores its default store width during a remount.
    // Never choose a phone camera for a desktop-sized mounted canvas.
    if (canvas && canvas.clientWidth > 0 && Math.abs(width - canvas.clientWidth) > 2) return;
    const nodes = getNodes().filter(node => !node.hidden);
    const portrait = width < 640 && nodes.length > 0 && nodes.every(node => node.data.phoneLayout === true);
    const anchor = nodes.find(node => node.id === anchorId) ?? nodes.find(node => !node.id.startsWith("display:")) ?? nodes[0];
    // Size the drawing surface independently of the phone toolbar, status and wrapping key.
    const phone = width < 640;
    const outside = phone && canvas?.clientHeight ? Math.max(0, frameElement.clientHeight - canvas.clientHeight) : 0;
    const frameSize = graphAdaptiveFrame({
      bounds: getNodesBounds(nodes), width, inspector, nodeCount: nodes.length, boundedPreview: boundedPreview || portrait || nodes.length <= 12 && nodes.every(node => node.data.semanticLayout === true),
      availableHeight: windowHeight - spaceAbove - 24 - outside - (phone ? PHONE_NAVIGATOR_HEIGHT : 0),
      focusHeight: focusCardHeight(anchor), focusPadding: padding, fitInWindow,
    });
    onLayoutAspect(frameSize.layoutAspect);
    onWholeFit?.(frameSize.fitAll);
    frameElement.style.setProperty("--graph-adaptive-height", `${frameSize.height + outside}px`);
    if (preserveViewport) {
      frameElement.dataset.graphCameraSettled = "true";
      return;
    }
    // Virtualization toggles initialized while the operator pans or zooms.
    // Only a new layout/frame may replace that deliberate camera position.
    const autoFitKey = JSON.stringify([layoutKey, width, height, anchorId, inspector, windowHeight, spaceAbove, padding]);
    if (lastAutoFitKey.current === autoFitKey) {
      frameElement.dataset.graphCameraSettled = "true";
      return;
    }
    // An interrupted resize may return to the last settled width after its
    // intermediate fit already moved the camera. That old receipt is stale.
    lastAutoFitKey.current = null;
    frameElement.dataset.graphCameraSettled = "false";
    // Frame every loaded node whenever captions stay legible at that fit; a
    // capped zoom keeps small graphs from opening as two giant cards. A graph
    // too dense to read whole opens on the anchor's neighbourhood, never a
    // lone card. The zoom controls sit bottom-left.
    // A phone's overview is its Paths list; its Graph view keeps a dense graph's
    // anchor at full-card zoom, since summary pills below zoom 1 are unreadable there.
    const legiblePath = !phone && primaryPathKey ? legiblePrefix(primaryPathKey.split("\n"), nodes, getNodesBounds, width, height, primaryZoom ?? GRAPH_LEGIBLE_FIT_ZOOM) : null;
    const focus = !portrait && !frameSize.fitAll && anchor ? (phone ? [{ id: anchor.id }] : legiblePath ?? neighbourhood(anchor.id, nodes.map(node => node.id), getEdges())) : null;
    // The whole graph is framed only because it reads at the legible zoom with symmetric padding.
    // The controls' left inset narrows the fit slightly, so hold the camera at that zoom; the
    // symmetric margin still covers the difference, so no card leaves the frame.
    const whole = { minZoom: portrait ? 48 / 56 : frameSize.wholeMinZoom, maxZoom: GRAPH_FIT_MAX_ZOOM };
    let options: FitViewOptions = { padding: phone ? { top: `${PHONE_INSET}px`, right: "8px", bottom: padding, left: "8px" } : { top: padding, right: padding, bottom: padding, left: CONTROLS_RESERVE }, duration: 0, ...whole,
      ...(focus ? phone ? { nodes: focus, minZoom: GRAPH_PHONE_FOCUS_MIN_ZOOM, maxZoom: 1.1 } : { nodes: focus, minZoom: legibleFitZoom(width), ...(legiblePath ? { maxZoom: PRIMARY_PATH_MAX_ZOOM } : {}), ...(legiblePath && primaryZoom ? { minZoom: primaryZoom, maxZoom: primaryZoom } : {}) } : {}) };
    let fitIds = focus ? new Set(focus.map(node => node.id)) : null;
    // Convergence must measure exactly the nodes passed to fitView.
    const fittedBounds = () => getNodesBounds(fitIds ? getNodes().filter(node => !node.hidden && fitIds?.has(node.id)) : getNodes().filter(node => !node.hidden));
    let cancelled = false;
    const frames: number[] = [];
    const settle = (pass: number) => {
      if (canvas && canvas.clientWidth > 0 && Math.abs(width - canvas.clientWidth) > 2) return;
      // A new reading order can inherit dimensions measured at the previous
      // zoom. Reconsider the complete graph after those captions settle; a
      // stale first measurement must not pin a small graph to one neighbour.
      if (pass > 0 && fitIds && getViewportForBounds(getNodesBounds(getNodes().filter(n => !n.hidden)), width, height, 0.05, 2, padding).zoom >= legibleFitZoom(width)) {
        fitIds = null;
        options = { padding: options.padding ?? padding, duration: 0, ...whole };
      }
      const before = fittedBounds();
      void fitWithin(fitView(options)).then(fitted => {
        // Zoom changes readable glyph/caption dimensions. Their observer and
        // React Flow measurements can finish after a second camera fit. Keep
        // fitting until measured bounds settle, with a bounded four-pass budget.
        if (cancelled) return;
        frames.push(requestAnimationFrame(() => frames.push(requestAnimationFrame(() => {
          if (cancelled) return;
          const after = fittedBounds();
          const stable = before.x === after.x && before.y === after.y && before.width === after.width && before.height === after.height;
          // Caption dimensions can oscillate around a zoom threshold. Once
          // the bounded budget is spent, keep this camera until geometry or
          // scope changes instead of restarting on virtualization updates.
          if ((fitted && pass > 0 && stable) || pass === 3) {
            // The rest of the flow lies below its path, so open with the path at the top rather than centred.
            if (portrait && nodes.every(node => node.data.phoneLinear === true)) {
              // A long phone story scrolls down from its first node. Centering
              // the full measured column wastes the first screen above it.
              const viewport = getViewport();
              void setViewport({ ...viewport, y: PHONE_INSET - after.y * viewport.zoom });
            } else if (legiblePath && fitIds) {
              const viewport = getViewport();
              // A map read at a fixed zoom also starts at its left edge, so no column space is wasted.
              const x = primaryZoom ? PRIMARY_PATH_LEFT_MARGIN - after.x * viewport.zoom : viewport.x;
              void setViewport({ x, zoom: viewport.zoom, y: PRIMARY_PATH_TOP_MARGIN - after.y * viewport.zoom });
            }
            lastAutoFitKey.current = autoFitKey;
            if (typeof getViewport === "function") recordFittedZoom(getViewport().zoom);
            frameElement.dataset.graphCameraSettled = "true";
          }
          else if (pass < 3) settle(pass + 1);
        }))));
      });
    };
    frames.push(requestAnimationFrame(() => settle(0)));
    return () => { cancelled = true; frames.forEach(cancelAnimationFrame); };
  }, [primaryZoom, boundedPreview, fitInWindow, padding, enabled, initialized, width, height, layoutKey, anchorId, inspector, preserveViewport, windowHeight, spaceAbove, canvas, fitView, getNodes, getNodesBounds, getEdges, getViewport, setViewport, onLayoutAspect, onWholeFit, primaryPathKey]);
  // Small screens focus one readable node. Always provide a way to reach the
  // other loaded nodes, including inventory views without an ordered path.
  if (boundedPreview || !initialized || width >= 640 || width <= 0) return null;
  const visibleNodes = getNodes().filter(node => !node.hidden);
  const orderedIds = navigationIds?.length ? navigationIds : [...visibleNodes]
    .sort((a, b) => a.position.x - b.position.x || a.position.y - b.position.y || a.id.localeCompare(b.id)).map(node => node.id);
  const navigator = <GraphNodeNavigator nodes={visibleNodes} orderedIds={orderedIds} />;
  return navigationMount ? createPortal(navigator, navigationMount) : <Panel position="top-center">{navigator}</Panel>;
}

/** A camera target is not an access hop or a claim that the whole graph is visible. */
function GraphNodeNavigator({ nodes, orderedIds }: { nodes: Node[]; orderedIds?: string[] | undefined }) {
  const { fitView } = useReactFlow();
  const canvas = useStore(state => state.domNode);
  const [targetId, setTargetId] = useState<string | null>(null);
  const byId = new Map(nodes.map(node => [node.id, node]));
  const ordered = orderedIds
    ? [...new Set(orderedIds)].flatMap(id => byId.has(id) ? [byId.get(id)!] : [])
    : nodes;
  const index = Math.max(0, ordered.findIndex(node => node.id === targetId));
  const target = ordered[index];
  if (ordered.length < 2 || !target) return null;
  const focus = async (node: Node) => {
    // A phone story can be taller than the browser. Panning within the canvas
    // alone leaves the selected card outside the visible part of the page.
    if (canvas && node.data.phoneLinear && canvas.clientHeight > window.innerHeight) {
      const card = canvas.querySelector<HTMLElement>(`.react-flow__node[data-id="${CSS.escape(node.id)}"]`);
      if (card) {
        card.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
        setTargetId(node.id);
        return;
      }
    }
    const fitted = await fitView({ nodes: [{ id: node.id }], minZoom: GRAPH_PHONE_FOCUS_MIN_ZOOM, maxZoom: 1, padding: 0.15, duration: 0 });
    if (fitted) setTargetId(node.id);
  };
  return <div className="rounded-lg border border-outline bg-surface p-1 shadow-sm">
    <div role="group" aria-label="Navigate loaded graph nodes" className="flex items-center gap-2">
      <button type="button" aria-label="Previous graph node" disabled={index === 0}
        className="graph-page-action min-h-11 px-3 disabled:opacity-40"
        onClick={() => void focus(ordered[index - 1]!)}>Previous</button>
      <div className="min-w-0 flex-1 text-center text-xs text-ink-secondary" aria-live="polite">
        <span>Canvas target · {index + 1} of {ordered.length}</span>
        <button type="button" className="block w-full truncate text-foreground underline underline-offset-4"
          aria-label={`Center graph node: ${String(target.data.label ?? readableNodeId(target.id))}`} onClick={() => void focus(target)}>
          {String(target.data.label ?? target.id)}
        </button>
        <span className="sr-only">Pan for connections · Fit all for overview</span>
      </div>
      <button type="button" aria-label="Next graph node" disabled={index >= ordered.length - 1}
        className="graph-page-action min-h-11 px-3 disabled:opacity-40"
        onClick={() => void focus(ordered[index + 1]!)}>Next</button>
    </div>
  </div>;
}

/** Zoom-compensated captions inflate a card measured before its focus fit;
 * its layout cell is the box the focused camera actually frames. */
function focusCardHeight(node: Node | undefined): number {
  const cell = node?.style?.minHeight;
  return typeof cell === "number" ? cell : node?.measured?.height ?? 0;
}

/**
 * React Flow's fit promise resolves on a d3 transition's "end", which never fires when another
 * camera move interrupts it, so an animated fit can leave this promise pending forever.
 */
function fitWithin(fit: Promise<boolean>) {
  return Promise.race([fit, new Promise<boolean>(resolve => setTimeout(() => resolve(false), FIT_WAIT_MS))]);
}

/** As much of the path from its start as still fits at a legible zoom; centring a clipped path would cut off where it begins. */
function legiblePrefix(ids: string[], nodes: Node[], bounds: (nodes: Node[]) => Rect, width: number, height: number, minimumZoom: number) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const path = ids.flatMap(id => byId.has(id) ? [byId.get(id)!] : []);
  let count = path.length;
  while (count > 1 && getViewportForBounds(bounds(path.slice(0, count)), width - 72, height, 0.05, 2, 0.08).zoom < minimumZoom) count--;
  return count ? path.slice(0, count).map(node => ({ id: node.id })) : null;
}

/** The anchor and up to six of its direct neighbours, so a dense graph still opens on context. */
function neighbourhood(anchorId: string, visibleIds: string[], edges: { source: string; target: string }[]) {
  const targets = graphInspectorTargets(anchorId, visibleIds, edges);
  if (targets.length > 1) return targets;
  const visible = new Set(visibleIds);
  const ids = new Set([anchorId]);
  for (const edge of edges) {
    if (ids.size >= 7) break;
    const other = edge.source === anchorId ? edge.target : edge.target === anchorId ? edge.source : null;
    if (other && visible.has(other)) ids.add(other);
  }
  return [...ids].map(id => ({ id }));
}
