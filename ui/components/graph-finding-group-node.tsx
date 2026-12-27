"use client";
import { COMPACT_GLYPH_SCALE } from "@/lib/graph-compact-glyph";
import { Handle, Position } from "@xyflow/react";
import { GraphCountHint } from "@/components/graph-count-hint";
import { Binoculars, Bug } from "lucide-react";
import type { LineageNodeData } from "@/components/lineage-nodes";

const HANDLE = "!h-1 !w-1 !border-0 !bg-transparent";
const GLYPH = `calc(var(--graph-node-glyph-size, 56px) * ${COMPACT_GLYPH_SCALE})`;

/** A display group opens canonical finding nodes; it is never fetched as an asset. */
export function GraphFindingGroupNode({ data }: { data: LineageNodeData }) {
  const count = data.readingFindings?.count ?? 0;
  const finding = data.pathPresentation && count === 1 ? data.label : undefined;
  const Icon = finding && /^CVE-\d{4}-\d{4,}$/i.test(finding) ? Bug : Binoculars;
  const suffix = ` on ${data.description}`;
  const title = finding && data.description && finding.endsWith(suffix) && finding.length > suffix.length
    ? finding.slice(0, -suffix.length) : data.label;
  const noun = count === 1 ? "finding" : "findings";
  const severity = data.readingFindings?.severity;
  return <div className="relative flex flex-col items-center text-center" style={{ width: "var(--graph-node-card-width, 240px)" }} data-graph-entity="finding-group">
    {/* Handles sit beside the button: an interactive element may not contain another. */}
    <div className="relative" style={{ width: GLYPH, height: GLYPH }}>
      <Handle type="target" position={data.phoneLayout ? Position.Top : Position.Left} className={HANDLE} />
      <Handle type="target" id="context" position={Position.Right} className={HANDLE} />
      <Handle type="target" id="from-above" position={Position.Top} className={HANDLE} />
      {data.phoneLayout && <>
        <Handle type="target" id="phone-left" position={Position.Left} className={HANDLE} />
        <Handle type="target" id="phone-right" position={Position.Right} className={HANDLE} />
        <Handle type="target" id="phone-down" position={Position.Bottom} className={HANDLE} />
      </>}
      <GraphCountHint text={`${finding ? finding + " · " : ""}${data.description}: ${count} linked ${noun}${severity ? ` · highest severity: ${severity}` : " · severity not rated"}. Click to expand.`}><button type="button" onClick={event => { event.stopPropagation(); data.readingFindings?.toggle(); }}
        aria-description={finding} aria-label={`Expand ${count} ${noun} for ${data.description ?? "component"}`}
        style={{ width: GLYPH, height: GLYPH, ...(severity ? { borderColor: `var(--severity-ring-${severity})`, color: `var(--severity-ring-${severity})` } : {}) }}
        className="nodrag nopan graph-entity-glyph relative flex items-center justify-center rounded-full border-2 border-[var(--graph-edge-risk)] bg-surface text-[var(--graph-edge-risk)] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring">
        <Icon style={{ width: `calc(var(--graph-node-icon-size, 28px) * ${COMPACT_GLYPH_SCALE})`, height: `calc(var(--graph-node-icon-size, 28px) * ${COMPACT_GLYPH_SCALE})` }} aria-hidden="true" />
      </button></GraphCountHint>
    </div>
    <div data-graph-caption className="flex flex-col items-center">
    {data.pathPresentation && data.label
      ? <span title={data.label} style={{ fontSize: "var(--graph-node-label-size, 14px)", maxWidth: "var(--graph-node-card-width, 240px)" }} className="mt-[0.4em] line-clamp-2 font-medium leading-tight text-foreground [overflow-wrap:anywhere]">{title}</span>
      : <span style={{ fontSize: "var(--graph-node-label-size, 14px)" }} className="mt-[0.4em] whitespace-nowrap font-semibold leading-tight text-foreground">{`Findings (${count})`}</span>}
    <span style={{ fontSize: "var(--graph-node-meta-size, 12px)" }} className={`${data.pathPresentation ? "mx-auto block w-max max-w-[8.5rem] text-center" : "whitespace-nowrap"} leading-tight text-ink-secondary`}>{data.pathPresentation ? `${(data.readingFindings?.severity ?? "unrated").replace(/^./, c => c.toUpperCase())} severity` : "Click to explore"}<span className="sr-only"> · {count} {noun}</span></span>
    </div>
    {/* A link from a card below arrives under the caption, never through it. */}
    <Handle type="target" id="from-below" position={Position.Bottom} className={HANDLE} />
  </div>;
}
