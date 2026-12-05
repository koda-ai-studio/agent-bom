"use client";

import type { FindingFacets } from "@/lib/api-types";
import { SEVERITY_FILTER_KEYS, type SeverityFilter } from "@/lib/findings-view";

type SeverityKey = Exclude<SeverityFilter, "all">;

/** Keyed by every severity filter so a new bucket cannot be left without a chip. */
const SEVERITY_META: Record<SeverityKey, { label: string; facet: keyof FindingFacets["severity"]; tone: string; optional?: boolean }> = {
  critical: { label: "Critical", facet: "critical", tone: "var(--severity-critical)" },
  high: { label: "High", facet: "high", tone: "var(--severity-high)" },
  medium: { label: "Medium", facet: "medium", tone: "var(--severity-medium)" },
  low: { label: "Low", facet: "low", tone: "var(--severity-low)" },
  info: { label: "Info", facet: "info", tone: "var(--severity-none)", optional: true },
  unrated: { label: "Unscored", facet: "unknown", tone: "var(--text-tertiary)" },
};
const SEVERITIES = SEVERITY_FILTER_KEYS.filter((key): key is SeverityKey => key !== "all").map((key) => ({ key, ...SEVERITY_META[key] }));

const MISSING_TITLE = "Counts not returned by the server for this query";

const UNRECONCILED_TITLE = "The server counted this signal per occurrence rather than per issue in this view, so the number is not shown; click to filter";

function sum(buckets: Record<string, number> | undefined): number {
  return Object.values(buckets ?? {}).reduce((total, value) => total + value, 0);
}

/** Rows the signal buckets must partition: every severity, or the selected one (the histogram excludes its own filter). */
function severityPopulation(facets: FindingFacets | null, severity: SeverityFilter): number | undefined {
  if (!facets?.severity) return undefined;
  if (severity === "all") return sum(facets.severity);
  return facets.severity[SEVERITY_META[severity].facet];
}

function countText(value: number | undefined, approximate: boolean): string {
  if (typeof value !== "number") return "—";
  return `${approximate ? "~" : ""}${value.toLocaleString()}`;
}

function Chip({ label, count, tone, active, title, onClick }: {
  label: string; count: string; tone?: string; active: boolean; title: string; onClick: () => void;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      aria-label={`${label} ${count}`}
      title={title}
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[color:var(--border-strong)] ${
        active
          ? "border-outline-strong bg-surface-elevated text-foreground"
          : "border-transparent text-ink-secondary hover:border-outline hover:text-foreground"
      }`}
    >
      {tone ? <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: tone }} /> : null}
      <span>{label}</span>
      <span className={`font-mono tabular-nums ${active ? "text-foreground" : "text-ink-tertiary"}`}>{count}</span>
    </button>
  );
}

/**
 * Whole-query severity and signal counts from the findings facets. Counts are
 * never derived from the loaded page; a missing facet shows an em dash.
 */
export function SeverityCountStrip({
  facets, approximate, totalLabel, severity, onSeverity, kevOnly, onKevOnly, reachableOnly, onReachableOnly,
}: {
  facets: FindingFacets | null;
  approximate: boolean;
  totalLabel: string;
  severity: SeverityFilter;
  onSeverity: (next: SeverityFilter) => void;
  kevOnly: boolean;
  onKevOnly: (next: boolean) => void;
  reachableOnly: boolean;
  onReachableOnly: (next: boolean) => void;
}) {
  const population = severityPopulation(facets, severity);
  const exploit = facets?.exploit_intelligence;
  const exploitOk = Boolean(exploit) && sum(exploit) === population;
  const reachOk = Boolean(facets?.reachability) && sum(facets?.reachability) === population;
  const kevCount = exploit && exploitOk ? exploit.kev_and_epss + exploit.kev_only : undefined;
  const reachableCount = reachOk ? facets?.reachability?.reachable : undefined;
  const kevTitle = !exploit ? MISSING_TITLE : !exploitOk ? UNRECONCILED_TITLE : "Known exploited (CISA KEV) in the filtered query";
  const reachTitle = !facets?.reachability ? MISSING_TITLE : !reachOk ? UNRECONCILED_TITLE : "An inbound graph path reaches the finding";
  const scopeNote = approximate ? "Bounded count for the filtered query" : "Count for the whole filtered query";
  return (
    <div role="group" aria-label="Severity and signal counts" className="flex flex-wrap items-center gap-1">
      <Chip label="All" count={totalLabel} active={severity === "all"} title="Every severity in the filtered query" onClick={() => onSeverity("all")} />
      <span aria-hidden="true" className="mx-1 h-4 w-px bg-[color:var(--border-subtle)]" />
      {SEVERITIES.map(({ key, label, facet, tone, optional }) => {
        const value = facets?.severity?.[facet];
        if (optional && !value && severity !== key) return null;
        return (
          <Chip key={key} label={label} tone={tone} count={countText(value, approximate)} active={severity === key}
            title={typeof value === "number" ? scopeNote : MISSING_TITLE}
            onClick={() => onSeverity(severity === key ? "all" : key)} />
        );
      })}
      <span aria-hidden="true" className="mx-1 h-4 w-px bg-[color:var(--border-subtle)]" />
      <Chip label="KEV" tone="var(--severity-critical)" count={countText(kevCount, approximate)} active={kevOnly}
        title={kevTitle} onClick={() => onKevOnly(!kevOnly)} />
      <Chip label="Reachable" tone="var(--severity-medium)" count={countText(reachableCount, approximate)} active={reachableOnly}
        title={reachTitle} onClick={() => onReachableOnly(!reachableOnly)} />
    </div>
  );
}
