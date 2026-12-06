"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { ExternalLink } from "lucide-react";

import { Drawer } from "@/components/drawer";
import { CryptoClassChip } from "@/components/inventory/crypto/crypto-breakdown-cards";
import { ICON_SIZE } from "@/lib/icon-sizes";
import { CRYPTO_FAMILY_LABELS, cryptoAssetLocation, cryptoAssetTypeLine, cryptoFindingHref, type CryptoAssetRow } from "@/lib/crypto-inventory";

function Meta({ label, value }: { label: string; value: ReactNode }) {
  return <div className="flex items-baseline justify-between gap-4 py-1.5">
    <dt className="shrink-0 text-[11px] font-medium uppercase tracking-[0.1em] text-ink-tertiary">{label}</dt>
    <dd className="min-w-0 text-right text-sm text-foreground [overflow-wrap:anywhere]">{value}</dd>
  </div>;
}

function names(values: string[]): string {
  return values.length ? values.join(", ") : "Not linked";
}

export function CryptoAssetDrawer({ row, onClose }: { row: CryptoAssetRow | null; onClose: () => void }) {
  const findingHref = row ? cryptoFindingHref(row) : null;
  return <Drawer open={row !== null} onClose={onClose} size="xl" resizable={false} ariaLabel="Crypto asset details"
    eyebrow="Crypto asset" title={row ? <span className="font-mono">{row.variant}</span> : ""}
    subtitle={row ? cryptoAssetTypeLine(row) : undefined}
    headerAside={row ? <CryptoClassChip value={row.classification} /> : undefined}>
    {row ? <div className="space-y-4">
      <dl className="divide-y divide-outline">
        <Meta label="Algorithm" value={row.algorithm} />
        <Meta label="Family" value={CRYPTO_FAMILY_LABELS[row.family] ?? row.family} />
        <Meta label="Location" value={<span className="font-mono text-xs">{cryptoAssetLocation(row)}</span>} />
        <Meta label="Evidence" value={<span className="font-mono text-xs">{row.api}</span>} />
        <Meta label="MCP servers" value={names(row.servers)} />
        <Meta label="Agents" value={names(row.agents)} />
        <Meta label="Last seen" value={row.last_seen ? <time dateTime={row.last_seen}>{new Date(row.last_seen).toLocaleString()}</time> : "Not recorded"} />
        <Meta label="Scan" value={<span className="font-mono text-xs">{row.scan_id}</span>} />
      </dl>
      {findingHref ? <Link href={findingHref} className="inline-flex items-center gap-1.5 rounded-lg border border-outline px-3 py-2 text-sm hover:bg-surface-muted">
        Open finding <ExternalLink className={ICON_SIZE.xs} aria-hidden="true" />
      </Link> : <p className="text-xs text-ink-secondary">
        {row.finding_id
          ? "This use is a finding, but it is outside the current findings read window or bound."
          : "Inventory only: this class is recorded for readiness tracking and never raises a finding."}
      </p>}
      {!row.agents.length && !row.servers.length ? <p className="text-xs text-ink-tertiary">
        Agent and MCP server links are recorded only when the file sits inside a discovered MCP server&apos;s working directory.
      </p> : null}
    </div> : null}
  </Drawer>;
}
