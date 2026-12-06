"use client";

import { useEffect, useState } from "react";
import { Search, X } from "lucide-react";

import { ICON_SIZE } from "@/lib/icon-sizes";
import { CRYPTO_CLASS_LABELS, CRYPTO_FAMILY_LABELS, type CryptoFilterKey, type CryptoFilters } from "@/lib/crypto-inventory";

const SELECT_CLASS = "h-8 rounded-full border border-outline bg-surface px-3 text-xs text-foreground focus:border-outline-strong focus:outline-none";

export function CryptoFilterBar({ filters, total, approximate, onFilter, onReset }: {
  filters: CryptoFilters;
  total: number | null;
  approximate: boolean;
  onFilter: (key: CryptoFilterKey, value: string) => void;
  onReset: () => void;
}) {
  const [search, setSearch] = useState(filters.q);
  useEffect(() => setSearch(filters.q), [filters.q]);
  useEffect(() => {
    const timer = window.setTimeout(() => { if (search !== filters.q) onFilter("q", search); }, 250);
    return () => window.clearTimeout(timer);
  }, [search, filters.q, onFilter]);
  const reach = filters.server ? { key: "server" as const, label: `MCP server: ${filters.server}` }
    : filters.agent ? { key: "agent" as const, label: `Agent: ${filters.agent}` } : null;
  const active = Boolean(filters.q || filters.cryptoClass || filters.cryptoFamily || filters.agent || filters.server);

  return <section aria-label="Crypto filters" className="flex flex-wrap items-center gap-2">
    <label className="relative min-w-[14rem] flex-1 sm:max-w-sm">
      <span className="sr-only">Search crypto assets</span>
      <Search className={`${ICON_SIZE.sm} absolute left-2.5 top-2 text-ink-tertiary`} aria-hidden="true" />
      <input value={search} onChange={(event) => setSearch(event.target.value)} maxLength={200} placeholder="Algorithm, file, call, agent…"
        className="h-8 w-full rounded-lg border border-outline bg-surface pl-8 pr-3 text-xs text-foreground placeholder:text-ink-tertiary focus:border-outline-strong focus:outline-none" />
    </label>
    <select aria-label="Filter by class" value={filters.cryptoClass} onChange={(event) => onFilter("cryptoClass", event.target.value)} className={SELECT_CLASS}>
      <option value="">All classes</option>
      {Object.entries(CRYPTO_CLASS_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select>
    <select aria-label="Filter by algorithm family" value={filters.cryptoFamily} onChange={(event) => onFilter("cryptoFamily", event.target.value)} className={SELECT_CLASS}>
      <option value="">All families</option>
      {Object.entries(CRYPTO_FAMILY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select>
    {reach ? <button type="button" onClick={() => onFilter(reach.key, "")} aria-label={`Remove ${reach.label}`}
      className="inline-flex h-8 items-center gap-1 rounded-full border border-outline-strong bg-surface-muted px-3 text-xs text-foreground">
      {reach.label}<X className={ICON_SIZE.xs} aria-hidden="true" />
    </button> : null}
    {active ? <button type="button" onClick={onReset} className="h-8 px-2 text-xs text-ink-secondary underline">Reset</button> : null}
    <span className="ml-auto text-xs text-ink-secondary" aria-live="polite">
      {total === null ? "Counting…" : <strong className="font-medium tabular-nums text-foreground">{`${total.toLocaleString()} crypto assets${approximate ? " (at least)" : ""}`}</strong>}
    </span>
  </section>;
}
