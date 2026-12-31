"use client";

import { useCallback, useSyncExternalStore } from "react";

/** Phone-width breakpoint shared by the embedded path graph's layout and toolbar. */
export const NARROW_VIEWPORT_QUERY = "(max-width: 639px)";

const wide = () => false;

function isNarrow(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia(NARROW_VIEWPORT_QUERY).matches;
}

export function useNarrowViewport(enabled = true): boolean {
  const subscribe = useCallback((onChange: () => void) => {
    if (!enabled || typeof window.matchMedia !== "function") return () => {};
    const media = window.matchMedia(NARROW_VIEWPORT_QUERY);
    media.addEventListener?.("change", onChange);
    return () => media.removeEventListener?.("change", onChange);
  }, [enabled]);
  return useSyncExternalStore(subscribe, enabled ? isNarrow : wide, wide);
}

/** Rows per list page: phone cards are several times taller than table rows, so a page holds fewer. */
export function useListPageSize(): number {
  return useNarrowViewport() ? 10 : 25;
}
