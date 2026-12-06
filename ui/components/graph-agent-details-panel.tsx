"use client";

import { X } from "lucide-react";
import type { ReactNode } from "react";

export const GRAPH_EDGE_LEGEND = "Amber: exposure route · Red: privileged access · Dashed: modeled · Dotted: evidence unavailable · Solid: recorded. Internet: recorded exposure flag. Focus or hover for the relationship.";

/** Secondary context for the agent canvas, beside it rather than stacked above it. */
export function GraphAgentDetailsPanel({ scopeTotals, children, onClose }: { scopeTotals?: string | undefined; children: ReactNode; onClose: () => void }) {
  return <aside aria-label="Connection details" className="flex w-80 shrink-0 flex-col border-l border-outline bg-surface text-xs text-ink-secondary">
    <div className="flex items-center justify-between border-b border-outline px-4 py-2">
      <h3 className="text-sm font-semibold text-foreground">Details</h3>
      <button type="button" aria-label="Close details" onClick={onClose} className="rounded-md p-1 hover:bg-surface-elevated hover:text-foreground"><X aria-hidden="true" className="h-4 w-4" /></button>
    </div>
    <div className="min-h-0 flex-1 overflow-y-auto">
      {scopeTotals && <Section title="Scope"><p>{scopeTotals}</p></Section>}
      <Section title="Exposure and tools">{children}</Section>
      <Section title="Legend"><p>{GRAPH_EDGE_LEGEND}</p></Section>
    </div>
  </aside>;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="border-b border-outline px-4 py-3 last:border-b-0">
    <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-ink-secondary">{title}</h4>
    {children}
  </section>;
}
