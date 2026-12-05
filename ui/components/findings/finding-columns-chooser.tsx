"use client";

import { ChevronDown, ChevronUp } from "lucide-react";
import { useLayoutEffect, useState } from "react";

import { Drawer } from "@/components/drawer";
import { FINDING_COLUMN_LABELS, defaultFindingColumns, type FindingColumnKey, type FindingColumnPreferences, type FindingColumnProfile } from "@/lib/finding-columns";

export function useCompactFindingsLayout() {
  const [compact, setCompact] = useState(false);
  useLayoutEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const query = window.matchMedia("(max-width: 767px)");
    const update = () => setCompact(query.matches);
    update();
    query.addEventListener?.("change", update);
    return () => query.removeEventListener?.("change", update);
  }, []);
  return compact;
}

export function FindingColumnsChooser({ preferences, onChange, profile }: { profile: FindingColumnProfile; preferences: FindingColumnPreferences; onChange: (next: FindingColumnPreferences) => void }) {
  const [open, setOpen] = useState(false);
  const compact = useCompactFindingsLayout();
  const [anchorTop, setAnchorTop] = useState(80);
  const move = (key: FindingColumnKey, delta: number) => {
    const order = [...preferences.order];
    const index = order.indexOf(key);
    const target = index + delta;
    if (target < 0 || target >= order.length) return;
    [order[index], order[target]] = [order[target]!, order[index]!];
    onChange({ ...preferences, order });
  };
  return <div>
    <button type="button" aria-haspopup="dialog" aria-expanded={open} onClick={(event) => { setAnchorTop(Math.min(event.currentTarget.getBoundingClientRect().bottom, window.innerHeight * 0.18)); setOpen(true); }} className="rounded-lg border border-outline px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-outline-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-[color:var(--border-strong)]">Columns</button>
    <Drawer open={open} onClose={() => setOpen(false)} title="Column preferences" ariaLabel="Column preferences" closeLabel="Close column preferences" backdropLabel="Dismiss column preferences" size="md" resizable={false}
      panelClassName={compact ? "" : "!h-auto self-start rounded-xl border !max-h-[min(80dvh,44rem)]"}
      panelStyle={compact ? {} : { marginTop: anchorTop, marginRight: 16 }}>
    <div className="space-y-3" aria-label="Column preferences">
      <p className="text-xs text-ink-secondary">Finding and Action stay visible. Preferences apply to both the table and mobile cards.</p>
      <ul className="space-y-1">
        {preferences.order.map((key, index) => <li key={key} className="flex items-center gap-2">
          <label className="flex flex-1 items-center gap-2 text-sm text-ink-secondary"><input type="checkbox" checked={!preferences.hidden.includes(key)} onChange={() => onChange({ ...preferences, hidden: preferences.hidden.includes(key) ? preferences.hidden.filter(item => item !== key) : [...preferences.hidden, key] })} />{FINDING_COLUMN_LABELS[key]}</label>
          <button type="button" aria-label={`Move ${FINDING_COLUMN_LABELS[key]} up`} disabled={index === 0} onClick={() => move(key, -1)} className="rounded border border-outline p-1 text-ink-secondary disabled:opacity-40"><ChevronUp className="h-4 w-4" /></button>
          <button type="button" aria-label={`Move ${FINDING_COLUMN_LABELS[key]} down`} disabled={index === preferences.order.length - 1} onClick={() => move(key, 1)} className="rounded border border-outline p-1 text-ink-secondary disabled:opacity-40"><ChevronDown className="h-4 w-4" /></button>
        </li>)}
      </ul>
      <button type="button" onClick={() => onChange(defaultFindingColumns(profile))} className="rounded border border-outline px-3 py-1.5 text-sm text-ink-secondary">Reset view</button>
    </div>
    </Drawer>
  </div>;
}
