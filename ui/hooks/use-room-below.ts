"use client";

import { useCallback, useState } from "react";

/** The shortest a canvas gets, so cards stay legible in a short window. */
const LEGIBLE_FLOOR = 420;
/** Kept free under the canvas so its bottom edge is visible. */
const BOTTOM_MARGIN = 16;

/** A canvas as tall as its graph, but no taller than the window has room for. */
export function fittedCanvasHeight(content: number, room: number | undefined): number {
  return room === undefined ? content : Math.max(LEGIBLE_FLOOR, Math.min(content, room));
}

/** Window height left under an element's top on first view, measured from the document top so scrolling does not change it. */
export function useRoomBelow(): [(element: HTMLElement | null) => void, number | undefined] {
  const [room, setRoom] = useState<number>();
  const ref = useCallback((element: HTMLElement | null) => {
    if (!element) return;
    setRoom(Math.round(window.innerHeight - (element.getBoundingClientRect().top + window.scrollY) - BOTTOM_MARGIN));
  }, []);
  return [ref, room];
}
