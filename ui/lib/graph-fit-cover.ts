import type { FitViewOptions } from "@xyflow/react";

type Padding = NonNullable<FitViewOptions["padding"]>;
type Rect = Pick<DOMRect, "left" | "right" | "width">;

/**
 * Fit padding that keeps the fitted graph clear of a details drawer open over the canvas's
 * right edge. The base padding is kept on every other side; a drawer that covers the whole
 * canvas, as on a phone, is a page of its own and changes nothing.
 */
export function coverAwarePadding(base: Padding, canvas: Rect | null, drawer: Rect | null): Padding {
  if (!canvas || !drawer || typeof base !== "number") return base;
  const covered = drawer.left < canvas.right && drawer.right > canvas.left && drawer.width < canvas.width * 0.7 ? canvas.right - drawer.left : 0;
  if (!covered) return base;
  return { top: base, left: base, bottom: base, right: `${Math.round(covered + base * (canvas.width - covered))}px` };
}
