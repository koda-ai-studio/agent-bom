import { getViewportForBounds, type Rect } from "@xyflow/react";

/** Largest camera zoom for an automatic fit; card text already scales against zoom. */
export const GRAPH_FIT_MAX_ZOOM = 1;
/** Lowest automatic fit at which card names and metadata render at 12px or more. */
export const GRAPH_LEGIBLE_FIT_ZOOM = 0.4;
/** From here up, a dense map's cards fit their layout rows, so it can show full cards instead of summaries. */
export const GRAPH_CARD_ZOOM = 0.7;
/** A phone's 220px cards wrap long names past their caption clamp below this zoom. */
export const GRAPH_PHONE_LEGIBLE_FIT_ZOOM = 0.7;

/** A phone's Graph view opens a dense graph on one full card, never a shrunken overview. */
export const GRAPH_PHONE_FOCUS_MIN_ZOOM = 0.85;

export function legibleFitZoom(width: number): number {
  return width >= 640 ? GRAPH_LEGIBLE_FIT_ZOOM : GRAPH_PHONE_LEGIBLE_FIT_ZOOM;
}

/** Lowest zoom of a small investigation graph's first view, so the whole graph fits a short canvas. */
export const COMPACT_FIT_ALL_MIN_ZOOM = 0.05;

/** A graph of at most this many drawn cards counts as small for "Fit all". */
export const COMPACT_FIT_ALL_MAX_CARDS = 16;

/**
 * Lowest zoom "Fit all" may use. A large topology keeps the readable floor and is panned;
 * a small investigation graph fits whole, as its first view does, so Fit all never shows less.
 */
export function fitAllZoomFloor(width: number, { compact }: { compact: boolean }): number {
  return compact && width >= 640 ? COMPACT_FIT_ALL_MIN_ZOOM : legibleFitZoom(width);
}

/** No fit, automatic or "Fit all", draws card text smaller than this on screen. */
export const LEGIBLE_CARD_TEXT_PX = 11;

/** Lowest zoom at which text drawn at `textPx` layout pixels stays legible. */
export function legibleZoomForText(textPx: number): number {
  return LEGIBLE_CARD_TEXT_PX / textPx;
}

/** Fit options that never zoom below `floor`: a topology too large for that is panned, not shrunk. */
/** The zoom controls sit at the canvas's left edge; a fit keeps this much clear there so no caption hides under them. */
export const CONTROLS_RESERVE = "72px";
/** On a phone the zoom controls run across the canvas's top-right corner: the frame grows by, and a fit keeps clear, this band. */
export const PHONE_CONTROLS_PX = 60;
type FitPadding = number | `${number}px` | `${number}%` | { top?: number | string; right?: number | string; bottom?: number | string; left?: number | string };

export function legibleFit<T extends { minZoom?: number; maxZoom?: number; padding?: FitPadding }>(options: T, floor: number): T & { minZoom: number; padding: FitPadding } {
  const minZoom = Math.max(options.minZoom ?? 0, floor);
  const padding = options.padding ?? { top: 0.08, right: 0.08, bottom: 0.08, left: CONTROLS_RESERVE };
  return { ...options, ...(options.maxZoom !== undefined && options.maxZoom < minZoom ? { maxZoom: minZoom } : {}), minZoom, padding };
}

/** Lowest zoom at which a bounded preview is fitted inside the window instead of growing the page. */
export const PREVIEW_IN_WINDOW_MIN_ZOOM = 0.3;

/** Geometry, not node count, determines the useful canvas and initial camera. */
export function graphAdaptiveFrame({ bounds, width, availableHeight, inspector, focusHeight = 0, focusPadding = 0.08, boundedPreview = false, fitInWindow = false }: {
  boundedPreview?: boolean;
  /** Fit a bounded preview inside the window at a closer zoom rather than growing the page. */
  fitInWindow?: boolean;
  bounds: Rect;
  width: number;
  availableHeight: number;
  inspector: boolean;
  /** Loaded cards. Accepted for callers; legibility is decided by zoom, not count. */
  nodeCount?: number;
  /** Measured height of the card a phone focuses when the graph is too dense to fit. */
  focusHeight?: number;
  /** React Flow numeric fit padding: the fitted box occupies height / (1 + padding). */
  focusPadding?: number;
}) {
  const ceiling = Math.max(240, availableHeight);
  const floor = Math.min(ceiling, inspector ? 432 : 320);
  const readableScale = Math.min(GRAPH_FIT_MAX_ZOOM, width / Math.max(1, bounds.width));
  let height = Math.round(boundedPreview && width < 640
    ? Math.max(floor, bounds.height * readableScale + 64 + PHONE_CONTROLS_PX)
    : Math.min(ceiling, Math.max(floor, bounds.height * readableScale + 64)));
  // A bounded desktop preview stays whole. It fits the window at a slightly closer zoom when it can,
  // so the canvas and its legend stay on screen, and grows past the window only when it cannot.
  let wholeMinZoom = legibleFitZoom(width);
  if (boundedPreview && width >= 640) {
    const whole = Math.ceil(bounds.height * GRAPH_LEGIBLE_FIT_ZOOM * (1 + focusPadding) + 80);
    const inWindow = getViewportForBounds(bounds, width, ceiling, 0.05, 2, focusPadding).zoom;
    if (fitInWindow && whole > ceiling && inWindow >= PREVIEW_IN_WINDOW_MIN_ZOOM) { height = ceiling; wholeMinZoom = Math.min(wholeMinZoom, inWindow); }
    else height = Math.max(height, whole);
  }
  const viewport = getViewportForBounds(bounds, width, height, 0.05, 2, 0.08);
  // A map too wide to fit would otherwise get a short frame sized to its fitted height, when it
  // is going to be read through this window and needs all of the room there is.
  const tallest = getViewportForBounds(bounds, width, ceiling, 0.05, 2, 0.08);
  // Zoom-compensated captions stay at 12px or more down to this scale, so the
  // whole graph opens framed. Denser graphs start at a neighbourhood; Fit all
  // still makes the complete returned topology available.
  const fitAll = viewport.zoom >= wholeMinZoom;
  // A phone always reads a map too wide to fit through its window, one card at a time.
  const window = !fitAll && !boundedPreview && (width < 640 || tallest.zoom < legibleFitZoom(width)) ? ceiling : height;
  // Chrome above a phone canvas can leave less room than one focused card at
  // its minimum zoom; the page scrolls, so grow the frame rather than clip it.
  const focusFloor = width < 640 && !fitAll && focusHeight > 0
    ? Math.ceil(focusHeight * GRAPH_PHONE_FOCUS_MIN_ZOOM * (1 + focusPadding))
    : 0;
  return { height: Math.max(window, focusFloor), fitAll, wholeMinZoom, layoutAspect: Math.round(width / ceiling * 100) / 100 };
}

/** The zoom the last automatic or Fit all camera settled at; the opening frame always shows full cards. */
let fittedZoom: number | null = null;
const fittedListeners = new Set<() => void>();
export function recordFittedZoom(zoom: number) {
  if (fittedZoom === zoom) return;
  fittedZoom = zoom;
  for (const listener of fittedListeners) listener();
}
export function subscribeFittedZoom(listener: () => void) { fittedListeners.add(listener); return () => { fittedListeners.delete(listener); }; }
export function currentFittedZoom() { return fittedZoom; }

/** Evidence flows keep full cards at and above the fitted zoom; once the operator zooms below both that zoom and the
 * card threshold, the zoom band (summary renderer) applies. */
export function evidenceFlowKeepsDetail(zoom: number, fitted: number | null): boolean {
  return fitted === null || zoom >= fitted - 1e-3 || zoom >= GRAPH_CARD_ZOOM;
}
