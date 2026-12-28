import { expect, it, vi } from "vitest";
import * as geometry from "@/lib/graph-caption-geometry";
import { blockedLinkCount } from "@/lib/graph-compact-arcs";

it("checks each distinct bend only once on a blocked horizontal link", () => {
  const measure = geometry.captionGeometry;
  // Every candidate collides at its first sample, so every call counts one curve.
  const hits = vi.fn(() => true);
  const mock = vi.spyOn(geometry, "captionGeometry").mockImplementation(input => ({ ...measure(input), hits }));
  try {
    const points = new Map([["a", { x: 0, y: 0 }], ["b", { x: 1200, y: 0 }]]);
    const link = [{ source: "a", target: "b" }];
    const text = (name: string) => ({ name, typeLine: "Server" });
    expect(blockedLinkCount(link, points, text, 224, 1)).toBe(1);
    // Both ends and their midpoint coincide. Each control has three choices.
    expect(hits).toHaveBeenCalledTimes(9);
    expect(blockedLinkCount(link, points, text, 224, 1)).toBe(1);
    expect(hits).toHaveBeenCalledTimes(9);
  } finally {
    mock.mockRestore();
  }
});
