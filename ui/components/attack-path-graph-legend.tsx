"use client";

import { Bug } from "lucide-react";

import { LINE_STYLE, PATH_STROKE, pathInk } from "@/components/attack-path-graph-edge";
import type { AttackPathGraphModel, EdgeEvidenceStyle } from "@/lib/attack-path-graph-model";
import { MARKER_KINDS, MARKER_META } from "@/lib/attack-path-graph-markers";

/** Line patterns follow the same edge evidence envelope in every view. */
const EVIDENCE_LABELS: Record<EdgeEvidenceStyle, string> = {
  receipt: "Hop receipt: directed, traversable, recorded",
  recorded: "Recorded",
  inferred: "Modeled or inferred",
  unrecorded: "No per-edge receipt",
};
const MARKERS = MARKER_KINDS.map(kind => ({ kind, ...MARKER_META[kind] }));

function LineSwatch({ dash, stroke, width = 2, round, dots }: { dash?: string | undefined; stroke: string; width?: number; round?: boolean; dots?: boolean }) {
  return (
    <svg width="28" height="8" aria-hidden="true" className="shrink-0">
      <line x1={dots ? 4 : 1} y1="4" x2={dots ? 24 : 27} y2="4" style={{ stroke, strokeWidth: width, strokeDasharray: dash, strokeLinecap: round ? "round" : undefined }} />
      {dots && <><circle cx="3" cy="4" r="2.5" style={{ fill: stroke }} /><circle cx="25" cy="4" r="2.5" style={{ fill: stroke }} /></>}
    </svg>
  );
}

/** Explains only the line styles, colours and markers this graph actually draws. */
export function AttackPathGraphLegend({ model, caption }: { model: AttackPathGraphModel; caption?: string | null | undefined }) {
  const evidence = [...new Set(model.edges.map(edge => edge.evidence === "receipt" ? "recorded" : edge.evidence))];
  const selected = model.edges.find(edge => edge.onPath && !edge.displayOnly);
  const related = model.edges.find(edge => !edge.onPath);
  const branches = model.nodes.some(node => node.role === "branch");
  const markers = MARKERS.filter(marker => model.nodes.some(node => node.markers.some(item => item.kind === marker.kind)));
  const findings = model.nodes.some(node => node.findings.length > 0);
  const twoWay = model.edges.some(edge => edge.bidirectional);
  const privilege = model.edges.some(edge => edge.relationship === "can_access");
  const item = "inline-flex items-center gap-1.5";
  return (
    <div className="space-y-1.5 border-t border-outline bg-surface px-3 py-2 text-xs text-ink-secondary">
    {caption ? <p data-path-caption>{caption}</p> : null}
    <ul aria-label="Graph legend" title="Hover or focus a line for its relationship" className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
      <li className={item}><LineSwatch stroke={selected ? pathInk(selected).color : PATH_STROKE.selected.color} width={PATH_STROKE.selected.width} />Selected path</li>
      {branches && <li className={item}><LineSwatch stroke={related ? pathInk(related).color : PATH_STROKE.connected.color} width={PATH_STROKE.connected.width} />Related asset</li>}
      {privilege && <li className={item}><LineSwatch stroke="var(--graph-edge-risk)" />Privileged access</li>}
      {evidence.map(kind => (
        <li key={kind} className={item}><LineSwatch stroke="var(--text-secondary)" dash={LINE_STYLE[kind].dash} round={kind === "unrecorded"} />{EVIDENCE_LABELS[kind]}</li>
      ))}
      {model.edges.some(edge => edge.displayOnly) && <li className={item}><LineSwatch stroke="var(--graph-edge-exposure)" width={1.7} />Internet: recorded exposure flag</li>}
      {twoWay && <li className={item}><LineSwatch stroke="var(--text-secondary)" width={1.5} dots />Two-way relationship</li>}
      {findings && <li className={item}><Bug className="h-3.5 w-3.5 text-foreground" aria-hidden="true" />Findings on asset · worst severity</li>}
      {markers.map(({ kind, label, Icon }) => (
        <li key={kind} className={item}><Icon className="h-3.5 w-3.5 text-foreground" aria-hidden="true" />{label}</li>
      ))}
    </ul>
    </div>
  );
}
