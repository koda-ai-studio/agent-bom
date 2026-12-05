"use client";

import { ChevronDown, ChevronRight } from "lucide-react";

import { FINDING_GROUPINGS, type FindingGroup, type FindingGrouping } from "@/lib/finding-grouping";

/** All / By asset / By agent, as a segmented radio group. */
export function FindingGroupingToggle({ value, onChange }: { value: FindingGrouping; onChange: (next: FindingGrouping) => void }) {
  return (
    <div role="radiogroup" aria-label="Group findings" className="inline-flex rounded-lg border border-outline p-0.5">
      {FINDING_GROUPINGS.map((option) => (
        <button
          key={option.key}
          type="button"
          role="radio"
          aria-checked={value === option.key}
          onClick={() => onChange(option.key)}
          className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
            value === option.key
              ? "border-outline-strong bg-surface-elevated font-medium text-foreground shadow-sm"
              : "border-transparent text-ink-tertiary hover:text-ink-secondary"
          }`}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

const BAND_LABELS = [
  ["critical", "C", "Critical", "var(--severity-critical)"],
  ["high", "H", "High", "var(--severity-high)"],
  ["medium", "M", "Medium", "var(--severity-medium)"],
  ["low", "L", "Low", "var(--severity-low)"],
  ["info", "I", "Info", "var(--severity-none)"],
  ["unknown", "U", "Unscored", "var(--text-tertiary)"],
] as const;

/** Collapsible group header: name, row count, and the non-zero severity counts. */
export function FindingGroupHeader({ group, expanded, onToggle }: { group: FindingGroup; expanded: boolean; onToggle: () => void }) {
  const count = group.rows.length;
  return (
    <button
      type="button"
      aria-expanded={expanded}
      onClick={onToggle}
      className="flex w-full min-w-0 items-center gap-2 px-3 py-2 text-left text-xs text-ink-secondary transition-colors hover:text-foreground"
    >
      {expanded ? <ChevronDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
      <span className="min-w-0 truncate font-medium text-foreground" title={group.key}>{group.label}</span>
      <span className="shrink-0 rounded-full bg-surface-elevated px-1.5 font-mono tabular-nums text-ink-secondary">{count}</span>
      <span className="flex shrink-0 items-center gap-2 font-mono tabular-nums">
        {BAND_LABELS.filter(([key]) => group.severity[key] > 0).map(([key, short, name, tone]) => (
          <span key={key} title={`${group.severity[key]} ${name}`} className="inline-flex items-center gap-1">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: tone }} />
            {short} {group.severity[key]}
          </span>
        ))}
      </span>
    </button>
  );
}
