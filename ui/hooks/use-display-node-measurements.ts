"use client";
import { useCallback, useMemo, useState } from "react";
import type { Node, NodeChange } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";

/** Keep display measurements local. Without a persistence handler the entire graph is read-only. */
export function useDisplayNodeMeasurements(nodes: Node<LineageNodeData>[], onNodesChange?: (changes: NodeChange<Node<LineageNodeData>>[]) => void) {
  const [measurements, setMeasurements] = useState(() => new Map<string, { width: number; height: number }>());
  const localIds = useMemo(() => new Set(nodes.filter(n => !onNodesChange || n.data.displayOnly).map(n => n.id)), [nodes, onNodesChange]);
  const change = useCallback((changes: NodeChange<Node<LineageNodeData>>[]) => {
    const canonical = changes.filter(c => "id" in c && !localIds.has(c.id));
    if (canonical.length) onNodesChange?.(canonical);
    const dimensions = changes.filter(c => c.type === "dimensions" && localIds.has(c.id));
    if (dimensions.length) setMeasurements(previous => {
      let next = previous;
      for (const c of dimensions) if (c.type === "dimensions" && c.dimensions
        && (next.get(c.id)?.width !== c.dimensions.width || next.get(c.id)?.height !== c.dimensions.height)) {
        if (next === previous) next = new Map([...previous].filter(([id]) => localIds.has(id)));
        next.set(c.id, c.dimensions);
      }
      return next;
    });
  }, [localIds, onNodesChange]);
  return { nodes: useMemo(() => nodes.map(n => localIds.has(n.id) && measurements.has(n.id)
    ? { ...n, measured: measurements.get(n.id)! } : n), [nodes, measurements, localIds]), onNodesChange: change };
}
