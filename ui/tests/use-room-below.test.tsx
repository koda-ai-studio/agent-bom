import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import { fittedCanvasHeight, useRoomBelow } from "@/hooks/use-room-below";

describe("fittedCanvasHeight", () => {
  it("keeps a graph that fits at its own height", () => {
    expect(fittedCanvasHeight(500, 700)).toBe(500);
  });
  it("shrinks a tall graph to the room left in the window, so its bottom is on screen", () => {
    expect(fittedCanvasHeight(730, 455)).toBe(455);
  });
  it("never shrinks below a legible floor, even in a short window", () => {
    expect(fittedCanvasHeight(730, 200)).toBe(420);
    expect(fittedCanvasHeight(300, 200)).toBe(420);
  });
  it("uses the graph's height until the room is measured", () => {
    expect(fittedCanvasHeight(730, undefined)).toBe(730);
  });
});

describe("useRoomBelow", () => {
  it("measures the window height left under the element's top, less a margin", () => {
    let room: number | undefined;
    function Probe() {
      const [ref, measured] = useRoomBelow();
      room = measured;
      return <div ref={ref} />;
    }
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 841 });
    const original = HTMLElement.prototype.getBoundingClientRect;
    HTMLElement.prototype.getBoundingClientRect = () => ({ top: 370 } as DOMRect);
    try {
      render(<Probe />);
    } finally {
      HTMLElement.prototype.getBoundingClientRect = original;
    }
    expect(room).toBe(841 - 370 - 16);
  });
});
