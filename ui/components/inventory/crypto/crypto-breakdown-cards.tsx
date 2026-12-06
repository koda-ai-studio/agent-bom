"use client";

import type { CryptoAssetPage, CryptoFilterKey, CryptoFilters } from "@/lib/crypto-inventory";
import { CRYPTO_CLASS_LABELS, CRYPTO_FAMILY_LABELS } from "@/lib/crypto-inventory";

const CLASS_CARD_ORDER = ["weak-now", "vulnerable-to-quantum", "pq-ready", "hybrid"] as const;

const CLASS_TONE: Record<string, string> = {
  "weak-now": "border-[color:var(--status-danger-border)] bg-[color:var(--status-danger-bg)] text-[color:var(--status-danger)]",
  "vulnerable-to-quantum": "border-[color:var(--status-warn-border)] bg-[color:var(--status-warn-bg)] text-[color:var(--status-warn)]",
  "pq-ready": "border-[color:var(--status-success-border)] bg-[color:var(--status-success-bg)] text-[color:var(--status-success)]",
  hybrid: "border-[color:var(--status-success-border)] bg-[color:var(--status-success-bg)] text-[color:var(--status-success)]",
};

export function CryptoClassChip({ value }: { value: string }) {
  const tone = CLASS_TONE[value] ?? "border-outline bg-surface-muted text-ink-secondary";
  return <span className={`inline-flex whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium ${tone}`}>
    {CRYPTO_CLASS_LABELS[value] ?? value}
  </span>;
}

type Entry = { key: string; label: string; count: number; active: boolean; onSelect: () => void };

function Card({ title, entries, empty, footnote }: { title: string; entries: Entry[]; empty: string; footnote?: string | undefined }) {
  const max = Math.max(1, ...entries.map((entry) => entry.count));
  return <section aria-label={title} className="flex min-w-0 flex-col rounded-xl border border-outline bg-surface p-3">
    <h2 className="mb-2 text-[11px] font-semibold uppercase tracking-[0.1em] text-ink-tertiary">{title}</h2>
    {entries.length === 0 ? <p className="text-xs text-ink-secondary">{empty}</p> : <ul className="space-y-0.5">
      {entries.map((entry) => <li key={entry.key}>
        <button type="button" aria-pressed={entry.active} onClick={entry.onSelect}
          className={`group relative flex w-full items-center justify-between gap-3 overflow-hidden rounded-md px-2 py-1 text-left text-xs transition-colors hover:bg-surface-muted focus-visible:outline-2 focus-visible:outline-offset-1 ${entry.active ? "bg-surface-muted font-semibold text-foreground" : "text-ink-secondary"}`}>
          <span aria-hidden="true" className="absolute inset-y-1 left-0 rounded-r bg-cyan-500/15 dark:bg-cyan-400/15" style={{ width: `${(entry.count / max) * 100}%` }} />
          <span className="relative min-w-0 truncate">{entry.label}</span>
          <span className="relative tabular-nums text-foreground">{entry.count.toLocaleString()}</span>
        </button>
      </li>)}
    </ul>}
    {footnote ? <p className="mt-auto pt-2 text-[11px] text-ink-tertiary">{footnote}</p> : null}
  </section>;
}

export function CryptoBreakdownCards({ facets, filters, onFilter }: {
  facets: CryptoAssetPage["facets"];
  filters: CryptoFilters;
  onFilter: (key: CryptoFilterKey, value: string) => void;
}) {
  const toggle = (key: CryptoFilterKey, current: string, value: string) => () => onFilter(key, current === value ? "" : value);
  const families = facets.by_family.map((item) => ({
    key: item.family, label: CRYPTO_FAMILY_LABELS[item.family] ?? item.family, count: item.count,
    active: filters.cryptoFamily === item.family, onSelect: toggle("cryptoFamily", filters.cryptoFamily, item.family),
  }));
  const classes = CLASS_CARD_ORDER.filter((klass) => klass !== "hybrid" || (facets.by_class[klass] ?? 0) > 0).map((klass) => ({
    key: klass, label: CRYPTO_CLASS_LABELS[klass] ?? klass, count: facets.by_class[klass] ?? 0,
    active: filters.cryptoClass === klass, onSelect: toggle("cryptoClass", filters.cryptoClass, klass),
  }));
  const reach = [
    ...facets.servers.map((item) => ({ ...item, kind: "server" as const })),
    ...facets.agents.map((item) => ({ ...item, kind: "agent" as const })),
  ].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)).slice(0, 8).map((item) => {
    const key: CryptoFilterKey = item.kind === "server" ? "server" : "agent";
    return {
      key: `${item.kind}:${item.name}`, label: `${item.name} · ${item.kind === "server" ? "MCP server" : "agent"}`, count: item.count,
      active: filters[key] === item.name, onSelect: toggle(key, filters[key], item.name),
    };
  });
  const unlinked = facets.unlinked_findings
    ? `${facets.unlinked_findings.toLocaleString()} weak or quantum-vulnerable uses sit outside any discovered MCP server.`
    : undefined;
  return <div className="grid gap-3 md:grid-cols-3">
    <Card title="By algorithm family" entries={families} empty="No algorithm families recorded." />
    <Card title="By class" entries={classes} empty="No classified uses recorded." />
    <Card title="Top agents and MCP servers" entries={reach} footnote={unlinked}
      empty="No crypto use is linked to an agent or MCP server; links exist only when a file sits in a discovered server's directory." />
  </div>;
}
