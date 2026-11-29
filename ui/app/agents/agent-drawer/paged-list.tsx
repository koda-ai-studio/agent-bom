"use client";

import { useMemo, useState, type ReactNode } from "react";

import { PaginationBar } from "@/components/pagination-bar";

export const DRAWER_PAGE_SIZE = 10;

/**
 * One bounded list for a drawer tab: a filter once the list outgrows a page,
 * dense rows, and the shared pagination bar. Never renders more than a page.
 */
export function PagedList<T extends { key: string }>({
  items,
  itemLabel,
  emptyText,
  searchText,
  renderRow,
  pageSize = DRAWER_PAGE_SIZE,
}: {
  items: T[];
  itemLabel: string;
  emptyText: string;
  searchText: (item: T) => string;
  renderRow: (item: T) => ReactNode;
  pageSize?: number;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const filtered = useMemo(() => filterItems(items, query, searchText), [items, query, searchText]);
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const current = Math.min(page, totalPages);
  const visible = filtered.slice((current - 1) * pageSize, current * pageSize);

  if (items.length === 0) return <p className="text-xs text-ink-secondary">{emptyText}</p>;
  return (
    <div className="space-y-2">
      {items.length > pageSize ? (
        <input
          type="search"
          aria-label={`Filter ${itemLabel}`}
          placeholder={`Filter ${itemLabel}`}
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setPage(1);
          }}
          className="w-full rounded-md border border-outline bg-[color:var(--surface)] px-2.5 py-1.5 text-xs text-foreground placeholder:text-ink-tertiary focus-visible:outline-2 focus-visible:outline-emerald-500"
        />
      ) : null}
      {visible.length === 0 ? (
        <p className="text-xs text-ink-secondary">No {itemLabel} match &ldquo;{query}&rdquo;.</p>
      ) : (
        <ul className="divide-y divide-outline rounded-lg border border-outline">{visible.map((item) => <li key={item.key}>{renderRow(item)}</li>)}</ul>
      )}
      {totalPages > 1 ? (
        <PaginationBar
          page={current}
          totalPages={totalPages}
          totalItems={filtered.length}
          itemLabel={itemLabel}
          onPrevious={() => setPage(current - 1)}
          onNext={() => setPage(current + 1)}
        />
      ) : null}
    </div>
  );
}

function filterItems<T>(items: T[], query: string, searchText: (item: T) => string): T[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return items;
  return items.filter((item) => searchText(item).toLowerCase().includes(needle));
}
