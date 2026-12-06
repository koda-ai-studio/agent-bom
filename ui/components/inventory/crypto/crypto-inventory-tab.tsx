"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

import { DataTable, type DataTableColumn } from "@/components/data-table";
import { CryptoAssetDrawer } from "@/components/inventory/crypto/crypto-asset-drawer";
import { CryptoBreakdownCards, CryptoClassChip } from "@/components/inventory/crypto/crypto-breakdown-cards";
import { CryptoFilterBar } from "@/components/inventory/crypto/crypto-filter-bar";
import { PageEmptyState, PageErrorState, PageLoadingState } from "@/components/states/page-state";
import {
  CRYPTO_PAGE_SIZE,
  cryptoAssetLocation,
  cryptoAssetTypeLine,
  fetchCryptoAssets,
  readCryptoFilters,
  withCryptoFilter,
  withoutCryptoFilters,
  type CryptoAssetPage,
  type CryptoAssetRow,
  type CryptoFilterKey,
} from "@/lib/crypto-inventory";

type Load = { status: "loading" } | { status: "error" } | { status: "ready"; page: CryptoAssetPage };

function reachCell(row: CryptoAssetRow) {
  if (!row.servers.length && !row.agents.length) return <span className="text-xs text-ink-tertiary">Not linked</span>;
  return <div className="min-w-0 text-xs [overflow-wrap:anywhere]">
    {row.servers.length ? <p className="text-foreground">{row.servers.join(", ")}</p> : null}
    {row.agents.length ? <p className="text-ink-tertiary">{row.agents.join(", ")}</p> : null}
  </div>;
}

const COLUMNS: DataTableColumn<CryptoAssetRow>[] = [
  { key: "asset", header: "Asset", cell: (row) => <div className="min-w-0 [overflow-wrap:anywhere]">
    <p className="font-mono text-[13px] font-medium text-foreground">{row.variant}</p>
    <p className="text-xs text-ink-tertiary">{cryptoAssetTypeLine(row)}</p>
  </div> },
  { key: "class", header: "Class", cell: (row) => <CryptoClassChip value={row.classification} /> },
  { key: "location", header: "File", cell: (row) => <span className="font-mono text-xs text-ink-secondary [overflow-wrap:anywhere]">{cryptoAssetLocation(row)}</span> },
  { key: "reach", header: "Reaches", cell: reachCell },
  { key: "lastSeen", header: "Last seen", className: "hidden lg:table-cell", cell: (row) => row.last_seen
    ? <time dateTime={row.last_seen} className="text-xs text-ink-secondary">{new Date(row.last_seen).toLocaleDateString()}</time>
    : <span className="text-xs text-ink-tertiary">Not recorded</span> },
];

export function CryptoInventoryTab() {
  const params = useSearchParams();
  const pathname = usePathname();
  const router = useRouter();
  const query = params.toString();
  const filters = useMemo(() => readCryptoFilters(new URLSearchParams(query)), [query]);
  const [load, setLoad] = useState<Load>({ status: "loading" });
  const [selected, setSelected] = useState<CryptoAssetRow | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoad((current) => current.status === "ready" ? current : { status: "loading" });
    fetchCryptoAssets(filters, controller.signal)
      .then((page) => { if (!controller.signal.aborted) setLoad({ status: "ready", page }); })
      .catch(() => { if (!controller.signal.aborted) setLoad({ status: "error" }); });
    return () => controller.abort();
  }, [filters, attempt]);

  const go = useCallback((next: string) => router.replace(next ? `${pathname}?${next}` : pathname, { scroll: false }), [pathname, router]);
  const onFilter = useCallback((key: CryptoFilterKey, value: string) => go(withCryptoFilter(new URLSearchParams(query), key, value)), [go, query]);
  const onReset = useCallback(() => go(withoutCryptoFilters(new URLSearchParams(query))), [go, query]);

  if (load.status === "loading") return <PageLoadingState title="Loading crypto inventory" detail="Reading the cryptographic inventory of the current scans." />;
  if (load.status === "error") return <PageErrorState title="Crypto inventory is unavailable"
    detail="The crypto inventory could not be read. Retry, or check that the API is reachable."
    action={{ label: "Retry", onClick: () => setAttempt((value) => value + 1), variant: "primary" }} />;

  const { page } = load;
  const filtered = Boolean(filters.q || filters.cryptoClass || filters.cryptoFamily || filters.agent || filters.server);
  const pages = Math.max(1, Math.ceil(page.total / CRYPTO_PAGE_SIZE));
  return <div className="space-y-4">
    <CryptoBreakdownCards facets={page.facets} filters={filters} onFilter={onFilter} />
    <CryptoFilterBar filters={filters} total={page.total} approximate={page.approximate} onFilter={onFilter} onReset={onReset} />
    {page.warnings.length ? <p role="status" className="rounded-lg border border-[color:var(--status-warn-border)] bg-[color:var(--status-warn-bg)] px-3 py-2 text-xs text-ink-secondary">
      Partial counts: {page.warnings.join(" ")}
    </p> : null}
    {page.total === 0 ? <PageEmptyState compact
      title={filtered ? "No crypto assets match these filters" : "No crypto assets recorded"}
      detail={filtered ? "Reset the filters or pick another card row." : "Scan a project with Python, JavaScript or TypeScript sources, keys or certificates to build its cryptographic inventory."}
      {...(filtered ? { action: { label: "Reset filters", onClick: onReset, variant: "secondary" as const } } : {})} /> : <>
      <DataTable<CryptoAssetRow> columns={COLUMNS} rows={page.assets} rowKey={(row) => row.key} caption="Crypto inventory"
        selectedKey={selected?.key} maxHeight="32rem" onRowClick={setSelected} />
      <nav aria-label="Crypto asset pages" className="flex flex-wrap items-center justify-between gap-3 text-xs text-ink-secondary">
        <span>Showing {(page.offset + 1).toLocaleString()}–{(page.offset + page.assets.length).toLocaleString()} of {page.total.toLocaleString()}</span>
        <div className="flex items-center gap-3">
          <button type="button" disabled={filters.page <= 1} onClick={() => onFilter("page", String(filters.page - 1))} className="graph-page-action min-h-10 disabled:opacity-50">Previous</button>
          <span>Page {filters.page} of {pages}</span>
          <button type="button" disabled={!page.has_more} onClick={() => onFilter("page", String(filters.page + 1))} className="graph-page-action min-h-10 disabled:opacity-50">Next</button>
        </div>
      </nav>
    </>}
    <CryptoAssetDrawer row={selected} onClose={() => setSelected(null)} />
  </div>;
}
