import { describe, expect, it } from "vitest";
import { coverAwarePadding } from "@/lib/graph-fit-cover";

const rect = (left: number, width: number) => ({ left, width, right: left + width });
const canvas = rect(0, 1200);

describe("fit padding around an open drawer", () => {
  it("keeps the fitted graph left of the drawer", () => {
    expect(coverAwarePadding(0.2, canvas, rect(800, 450))).toEqual({ top: 0.2, left: 0.2, bottom: 0.2, right: "560px" });
  });

  it("is the base padding with no drawer over the canvas", () => {
    expect(coverAwarePadding(0.2, canvas, null)).toBe(0.2);
    expect(coverAwarePadding(0.2, canvas, rect(1300, 400))).toBe(0.2);
  });

  it("ignores a drawer that is the whole canvas, as on a phone", () => {
    expect(coverAwarePadding(0.2, canvas, rect(0, 1200))).toBe(0.2);
  });
});
