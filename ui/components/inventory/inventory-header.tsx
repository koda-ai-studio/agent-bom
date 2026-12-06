"use client";

import Link from "next/link";

export type InventoryTab = "assets" | "cryptography";

export function inventoryTab(value: string | null): InventoryTab {
  return value === "cryptography" ? "cryptography" : "assets";
}

const TABS: { key: InventoryTab; label: string; href: string }[] = [
  { key: "assets", label: "Assets", href: "/inventory" },
  { key: "cryptography", label: "Cryptography", href: "/inventory?tab=cryptography" },
];

export function InventoryHeader({ tab }: { tab: InventoryTab }) {
  return <div className="space-y-3">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Asset inventory</h1>
        <p className="mt-1 max-w-2xl text-sm text-ink-secondary">
          Explore what exists across your environments, where it comes from, and how it connects.
        </p>
        <p className="mt-1 text-xs text-ink-tertiary">Recorded assets are separate from collection and assessment coverage.</p>
      </div>
      <Link href="/connections" className="rounded-lg border border-outline px-3 py-2 text-sm hover:bg-surface-muted">Manage connections</Link>
    </header>
    <nav aria-label="Inventory views" className="flex gap-1 border-b border-outline">
      {TABS.map((entry) => <Link key={entry.key} href={entry.href} aria-current={entry.key === tab ? "page" : undefined}
        className={`-mb-px border-b-2 px-3 py-2 text-sm transition-colors ${entry.key === tab
          ? "border-cyan-600 font-medium text-foreground dark:border-cyan-400"
          : "border-transparent text-ink-secondary hover:text-foreground"}`}>
        {entry.label}
      </Link>)}
    </nav>
  </div>;
}
