"use client";
import { Handle, Position } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";

const HANDLE = "!h-1 !w-1 !border-0 !bg-transparent";

/** The frame around one asset's expanded findings; the findings inside stay canonical nodes. */
export function GraphFindingFrameNode({ data }: { data: LineageNodeData }) {
  const frame = data.findingFrame!;
  return <div data-finding-frame={data.displayTargetId} aria-label={`${frame.count} findings for ${data.description}`}
    style={{ width: frame.width, height: frame.height }}
    className="pointer-events-none relative rounded-2xl border-2 border-dashed border-outline bg-[color-mix(in_srgb,var(--surface-muted)_60%,transparent)]">
    <Handle type="target" position={Position.Left} className={HANDLE} style={{ top: frame.anchorY }} />
    {frame.collapse && <div className="absolute inset-x-0 top-0 flex -translate-y-1/2 justify-center">
      <button type="button" onClick={event => { event.stopPropagation(); frame.collapse?.(); }}
        style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} className="nodrag nopan pointer-events-auto rounded-full border border-outline bg-surface-elevated px-[1em] py-[0.35em] font-medium text-foreground shadow-sm hover:bg-surface-muted focus-visible:outline-2 focus-visible:outline-ring">
        Click to collapse<span className="sr-only"> findings for {data.description}</span>
      </button>
    </div>}
    <p style={{ fontSize: "var(--graph-node-label-size, 14px)" }} className="absolute left-[1.5em] top-[1.6em] max-w-[85%] truncate text-ink-secondary">
      <span className="font-semibold text-foreground">{data.description}</span> · {frame.count} finding{frame.count === 1 ? "" : "s"}
    </p>
    {frame.shown < frame.count && <div className="absolute inset-x-0 bottom-[1em] flex justify-center" style={{ fontSize: "var(--graph-node-label-size, 14px)" }}>
      <button type="button" onClick={event => { event.stopPropagation(); frame.viewAll?.(); }} disabled={!frame.viewAll}
        className="nodrag nopan pointer-events-auto rounded-md px-[0.5em] py-[0.25em] font-medium text-foreground underline underline-offset-2 disabled:no-underline disabled:opacity-60">
        Showing {frame.shown} of {frame.count} · View all
      </button>
    </div>}
  </div>;
}
