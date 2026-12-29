"use client";

import { ArrowRight } from "lucide-react";
import { countLabel } from "@/lib/count-label";
import type { TopRisk } from "@/lib/graph-top-risk";

const typeName = (nodeType: string) => nodeType.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();

export function RiskSeverity({ severity }: { severity?: string | undefined }) {
  if (!severity) return null;
  return <span data-severity={severity} className="inline-flex items-center gap-1 font-medium capitalize text-foreground">
    <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full" style={{ background: `var(--severity-ring-${severity}, var(--severity-none))` }} />
    {severity}
  </span>;
}

export function RiskRank({ rank, severity }: { rank: number; severity?: string | undefined }) {
  return <span data-rank={rank} style={{ borderColor: `var(--severity-ring-${severity ?? "none"}, var(--border-strong))` }}>{rank}</span>;
}

/** The first reading of a map too large to label: what the records rank riskiest, and where to start. */
export function GraphTopRisks({ risks, loaded, onSelect, onPreview }: {
  risks: TopRisk[];
  loaded: number;
  onPreview?: (id: string | null) => void;
  onSelect: (id: string) => void;
}) {
  const lead = risks[0];
  if (!lead) return null;
  return <aside data-testid="graph-top-risks" aria-label="Highest recorded risk" className="estate-risks">
    <div className="px-3 pb-1 pt-2.5">
      <h2 className="text-sm font-semibold text-foreground">Highest recorded risk</h2>
      <p className="text-xs text-ink-secondary">Ranked across {countLabel(loaded, "asset")} by score, then severity.</p>
    </div>
    <ol className="min-h-0 overflow-y-auto px-2">
      {risks.map((risk, index) => <li key={risk.id} data-testid="graph-top-risk" className={index > 2 ? "max-sm:hidden" : undefined}>
        <button type="button" onClick={() => onSelect(risk.id)} title={risk.label}
          onMouseEnter={() => onPreview?.(risk.id)} onMouseLeave={() => onPreview?.(null)}
          onFocus={() => onPreview?.(risk.id)} onBlur={() => onPreview?.(null)}>
          <RiskRank rank={index + 1} severity={risk.severity} />
          <span data-risk-label>{risk.label}</span>
          {risk.riskScore !== undefined && <span data-risk-score={risk.riskScore}><span className="sr-only">Risk score </span>{risk.riskScore.toFixed(1)}</span>}
          <span className="estate-risk-meta">
            <RiskSeverity severity={risk.severity} />
            {risk.kev && <span className="font-medium text-foreground">· KEV</span>}
            <span>· {typeName(risk.nodeType)}</span>
            {risk.count > 1 && <span>· {risk.count} assets</span>}
          </span>
        </button>
      </li>)}
    </ol>
    <div className="px-3 pb-3 pt-1.5">
      <button type="button" onClick={() => onSelect(lead.id)} aria-label={`Investigate top risk: ${lead.label}`}
        className="estate-investigate">
        Investigate top risk <ArrowRight className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  </aside>;
}
