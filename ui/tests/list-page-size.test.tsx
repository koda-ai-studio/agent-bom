import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { useListPageSize, useNarrowViewport } from "@/hooks/use-narrow-viewport";

function viewport(initial: boolean) {
  const state = { matches: initial, listeners: new Set<() => void>() };
  vi.stubGlobal("matchMedia", () => ({
    get matches() { return state.matches; },
    addEventListener: (_: string, listener: () => void) => state.listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => state.listeners.delete(listener),
  }));
  return { set(next: boolean) { state.matches = next; state.listeners.forEach((listener) => listener()); }, state };
}

afterEach(() => vi.unstubAllGlobals());

describe("list page size", () => {
  it("is right on the first render, so a phone does not fetch the desktop page first", () => {
    viewport(true);
    const seen: number[] = [];
    renderHook(() => { seen.push(useListPageSize()); });
    expect(new Set(seen)).toEqual(new Set([10]));
  });

  it("follows the viewport and stops listening on unmount", () => {
    const view = viewport(false);
    const { result, unmount } = renderHook(() => useListPageSize());
    expect(result.current).toBe(25);
    act(() => view.set(true));
    expect(result.current).toBe(10);
    unmount();
    expect(view.state.listeners.size).toBe(0);
  });

  it("stays wide when disabled", () => {
    viewport(true);
    expect(renderHook(() => useNarrowViewport(false)).result.current).toBe(false);
  });
});
