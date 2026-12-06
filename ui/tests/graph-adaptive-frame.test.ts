import { expect, it } from "vitest";
import { fitAllZoomFloor, GRAPH_LEGIBLE_FIT_ZOOM, GRAPH_PHONE_FOCUS_MIN_ZOOM, graphAdaptiveFrame, legibleFitZoom } from "@/lib/graph-adaptive-frame";

it("asks a phone for a closer legible fit than a desktop", () => {
  expect(legibleFitZoom(1134)).toBe(0.4);
  expect(legibleFitZoom(358)).toBe(0.7);
});

it("sizes by measured shape and available space, without a node-count cutoff", () => {
  const base = { width: 800, availableHeight: 700, inspector: true };
  const short = graphAdaptiveFrame({ ...base, bounds: { x: 0, y: 0, width: 600, height: 160 } });
  const tall = graphAdaptiveFrame({ ...base, bounds: { x: 0, y: 0, width: 800, height: 640 } });
  expect(short.height).toBeLessThan(tall.height);
  expect(short.height).toBeGreaterThanOrEqual(400);
  expect(tall.height).toBeLessThanOrEqual(700);
  expect(tall.fitAll).toBe(true);
});

it("adapts to a short window and keeps a dense context readable", () => {
  const bounds = { x: 0, y: 0, width: 4000, height: 2200 };
  const frame = graphAdaptiveFrame({ width: 700, availableHeight: 340, inspector: false, bounds });
  expect(frame.height).toBeLessThanOrEqual(340);
  expect(frame.fitAll).toBe(false);
});

it("reports the available aspect independently of the chosen canvas height", () => {
  const base = { availableHeight: 600, inspector: true, bounds: { x: 0, y: 0, width: 1000, height: 700 } };
  expect(graphAdaptiveFrame({ ...base, width: 600 }).layoutAspect).toBe(1);
  expect(graphAdaptiveFrame({ ...base, width: 1200 }).layoutAspect).toBe(2);
});

it("keeps a phone's focused card whole when page chrome leaves less room than the card", () => {
  // Measured at 390x844: ten reference-lab cards, 306px left below the chrome, 360px anchor card.
  const bounds = { x: 0, y: 0, width: 1450, height: 1360 };
  const frame = graphAdaptiveFrame({ width: 356, availableHeight: 306, inspector: false, bounds, focusHeight: 360 });
  expect(frame.fitAll).toBe(false);
  expect(frame.height / (1 + 0.08)).toBeGreaterThanOrEqual(360 * GRAPH_PHONE_FOCUS_MIN_ZOOM);
  const roomy = graphAdaptiveFrame({ width: 356, availableHeight: 306, inspector: false, bounds, focusHeight: 360, focusPadding: 0.25 });
  expect(roomy.height / (1 + 0.25)).toBeGreaterThanOrEqual(360 * GRAPH_PHONE_FOCUS_MIN_ZOOM);
  expect(roomy.height).toBeLessThan(400);
});

it("does not grow a desktop or whole-graph frame for a focus card", () => {
  const dense = { x: 0, y: 0, width: 4000, height: 2200 };
  expect(graphAdaptiveFrame({ width: 900, availableHeight: 306, inspector: false, bounds: dense, focusHeight: 360 }).height).toBeLessThanOrEqual(306);
  const compact = { x: 0, y: 0, width: 300, height: 200 };
  const whole = graphAdaptiveFrame({ width: 356, availableHeight: 306, inspector: false, bounds: compact, focusHeight: 360 });
  expect(whole.fitAll).toBe(true);
  expect(whole.height).toBeLessThanOrEqual(306);
});

it("gives a bounded phone preview scrollable height to show both connected nodes", () => {
  const frame = graphAdaptiveFrame({ width: 356, availableHeight: 240, inspector: false,
    bounds: { x: 0, y: 0, width: 240, height: 520 }, boundedPreview: true });
  expect(frame.fitAll).toBe(true);
  expect(frame.height).toBeGreaterThan(520);
});

it("keeps a bounded desktop context whole at the readable floor when it needs a little more height", () => {
  const frame = graphAdaptiveFrame({ width: 1134, availableHeight: 594, inspector: false,
    bounds: { x: 0, y: 0, width: 2200, height: 1440 }, boundedPreview: true });
  expect(frame.height).toBeGreaterThanOrEqual(1440 * 0.4 * 1.08 + 80);
  expect(frame.fitAll).toBe(true);
});

it("keeps the same context whole and in the window when the canvas fits in the window", () => {
  const frame = graphAdaptiveFrame({ width: 1134, availableHeight: 594, inspector: false,
    bounds: { x: 0, y: 0, width: 2200, height: 1440 }, boundedPreview: true, fitInWindow: true });
  expect(frame.height).toBeLessThanOrEqual(594);
  expect(frame.fitAll).toBe(true);
});

it("still grows past the window for a bounded context that would need a far closer zoom", () => {
  const frame = graphAdaptiveFrame({ width: 1134, availableHeight: 400, inspector: false,
    bounds: { x: 0, y: 0, width: 900, height: 2400 }, boundedPreview: true, fitInWindow: true });
  expect(frame.height).toBeGreaterThanOrEqual(2400 * 0.4 * 1.08 + 80);
  expect(frame.fitAll).toBe(true);
});

it("lets Fit all show every card of a small investigation graph, as its first view does", () => {
  expect(fitAllZoomFloor(1200, { compact: true })).toBeLessThan(GRAPH_LEGIBLE_FIT_ZOOM);
  expect(fitAllZoomFloor(1200, { compact: false })).toBe(GRAPH_LEGIBLE_FIT_ZOOM);
  expect(fitAllZoomFloor(390, { compact: false })).toBe(legibleFitZoom(390));
});

it("fits a bounded desktop preview inside the window when a slightly closer zoom keeps it whole", () => {
  const frame = graphAdaptiveFrame({ width: 1250, availableHeight: 560, inspector: false,
    bounds: { x: 0, y: 0, width: 1500, height: 1480 }, boundedPreview: true, fitInWindow: true });
  expect(frame.height).toBeLessThanOrEqual(560);
  expect(frame.fitAll).toBe(true);
  expect(frame.wholeMinZoom).toBeGreaterThanOrEqual(0.3);
  expect(frame.wholeMinZoom).toBeLessThan(GRAPH_LEGIBLE_FIT_ZOOM);
});
