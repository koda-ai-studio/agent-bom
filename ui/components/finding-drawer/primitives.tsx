"use client";

import { useState, type ReactNode } from "react";
import { Loader2 } from "lucide-react";

import { uniqueStrings } from "@/lib/findings-view";

/** One section card in a tab body. */
export function Panel({ title, children, accent = false }: { title: string; children: ReactNode; accent?: boolean }) {
  return (
    <section className={`min-w-0 rounded-xl border border-outline bg-surface-elevated p-4 ${accent ? "border-l-2 border-l-[color:var(--accent-mint)]" : ""}`}>
      <h4 className="text-[11px] font-semibold uppercase tracking-wide text-ink-tertiary">{title}</h4>
      <div className="mt-2.5">{children}</div>
    </section>
  );
}

export function KeyVal({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 break-words" aria-label={`${label}: ${value}`}>
      <span className="text-ink-tertiary">{label}:</span> <span>{value}</span>
    </div>
  );
}

function Chip({ children, mono = false }: { children: ReactNode; mono?: boolean }) {
  return (
    <span className={`rounded border border-outline bg-surface px-2 py-0.5 text-[11px] text-ink-secondary ${mono ? "font-mono" : ""}`}>
      {children}
    </span>
  );
}

const TAG_LIMIT = 8;

/** Chips for a list, collapsed behind a count past eight so a long list never becomes a tower. */
export function TagList({ label, values, mono = false }: { label: string; values: string[]; mono?: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const unique = uniqueStrings(values);
  if (unique.length === 0) return null;
  const shown = expanded ? unique : unique.slice(0, TAG_LIMIT);
  const noun = label.replace(/^[A-Z][a-z]/, (start) => start.toLowerCase());
  return (
    <div className="space-y-2">
      <div className="text-[11px] font-medium uppercase tracking-wide text-ink-tertiary">{label}</div>
      <div className="flex flex-wrap items-center gap-1.5">
        {shown.map((value) => <Chip key={`${label}:${value}`} mono={mono}>{value}</Chip>)}
        {unique.length > TAG_LIMIT ? (
          <button
            type="button"
            onClick={() => setExpanded((value) => !value)}
            className="text-[11px] font-medium text-accent-mint hover:underline"
          >
            {expanded ? "Show fewer" : `Show all ${unique.length} ${noun}`}
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function CodeLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="mt-2">
      <div className="text-[11px] font-medium uppercase tracking-wide text-ink-tertiary">{label}</div>
      <code className="mt-1 block overflow-x-auto rounded bg-surface px-2 py-1.5 text-[11px] text-foreground">{value}</code>
    </div>
  );
}

export function ActionButton({
  label,
  busy = false,
  disabled = false,
  title,
  onClick,
  children,
}: {
  label: string;
  busy?: boolean;
  disabled?: boolean;
  title?: string | undefined;
  onClick: () => void;
  children?: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={busy || disabled}
      title={title}
      className="inline-flex items-center gap-1.5 rounded-lg border border-outline bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary transition-colors hover:border-outline-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
    >
      {busy ? <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" /> : children}
      {label}
    </button>
  );
}
