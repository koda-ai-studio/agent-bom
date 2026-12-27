"use client";

import { useState } from "react";
import type { LineageNodeType } from "@/components/lineage-nodes";
import type { FilterState } from "@/components/lineage-filter";

export type FilterGroupId = "layers" | "severity" | "edges" | "traversal" | "agent";

/** Count only layer types compatible with the other active filters. */
export function layerSelection(filters: FilterState, available?: ReadonlySet<LineageNodeType>) {
  const all = Object.keys(filters.layers) as LineageNodeType[];
  if (!all.some(key => filters.layers[key])) return `0/${all.length} selected`;
  const keys = all.filter(key => !available || available.has(key));
  return keys.length ? `${keys.filter(key => filters.layers[key]).length}/${keys.length} on` : "No matches";
}

/** Each filter group with its current value, shown on its pill. */
export function filterGroups(filters: FilterState, agentNames: readonly string[], available?: ReadonlySet<LineageNodeType>): { id: FilterGroupId; label: string; summary: string }[] {
  return [
    { id: "layers", label: "Layers", summary: layerSelection(filters, available) },
    { id: "severity", label: "Severity", summary: filters.severity ? `${filters.severity}+` : "all" },
    { id: "edges", label: "Edges", summary: filters.relationshipScope },
    { id: "traversal", label: "Traversal", summary: `depth ${filters.maxDepth}` },
    ...(agentNames.length > 1 ? [{ id: "agent" as const, label: "Agent", summary: filters.agentName ?? "all" }] : []),
  ];
}

/** One filter group at a time, chosen from a row of pills that carry each group's current value. */
export function FilterGroupPills({ groups, selected, onSelect }: {
  groups: readonly { id: FilterGroupId; label: string; summary: string }[];
  selected: FilterGroupId;
  onSelect: (id: FilterGroupId) => void;
}) {
  return (
    <div role="group" aria-label="Filter groups" className="flex flex-wrap gap-1.5">
      {groups.map(group => (
        <button key={group.id} type="button" aria-pressed={selected === group.id} onClick={() => onSelect(group.id)}
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] ${selected === group.id ? "border-emerald-500 bg-emerald-500/10 text-foreground" : "border-outline text-ink-secondary hover:text-foreground"}`}>
          <span className="font-medium">{group.label}</span>
          <span className="text-ink-tertiary">{group.summary}</span>
        </button>
      ))}
    </div>
  );
}

type Layer = { key: LineageNodeType; label: string; color: string };

/**
 * Layers as compact toggle pills. Layers present in the loaded graph come first; the rest fold behind one
 * control, and a search reaches every layer.
 */
export function LayerChoices({ layers, checked, present, query, onToggle }: {
  layers: readonly Layer[];
  checked: (key: LineageNodeType) => boolean;
  present: (key: LineageNodeType) => boolean;
  query: string;
  onToggle: (key: LineageNodeType) => void;
}) {
  const [showAbsent, setShowAbsent] = useState(false);
  const needle = query.trim().toLowerCase();
  const matches = layers.filter(layer => layer.label.toLowerCase().includes(needle));
  const absent = needle ? [] : matches.filter(layer => !present(layer.key));
  const shown = needle || showAbsent ? matches : matches.filter(layer => present(layer.key));
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-1.5">
        {shown.map(({ key, label, color }) => (
          <label key={key} className={`relative inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-0.5 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-emerald-500 ${checked(key) ? "border-emerald-500/60 bg-emerald-500/10 text-foreground" : "border-outline text-ink-tertiary line-through decoration-ink-tertiary/60"} ${present(key) ? "" : "opacity-70"}`}>
            <input type="checkbox" checked={checked(key)} onChange={() => onToggle(key)} className="absolute inset-0 cursor-pointer appearance-none rounded-full opacity-0" />
            <span className={`h-2 w-2 rounded-full ${color}`} aria-hidden="true" />
            {label}
          </label>
        ))}
      </div>
      {needle && !shown.length && <p role="status">No matching layer names. Try a different search.</p>}
      {!needle && (!layers.some(layer => checked(layer.key))
        ? <p role="status">All layers hidden. Choose a layer or Show all.</p>
        : !shown.length && <p role="status">No layers match the current filters. Try changing severity or traversal.</p>)}
      {!needle && absent.length > 0 && (
        <button type="button" aria-expanded={showAbsent} onClick={() => setShowAbsent(!showAbsent)} className="text-[11px] text-ink-secondary underline underline-offset-2 hover:text-foreground">
          {showAbsent ? "Hide layers outside current filters" : `+${absent.length} layers outside current filters`}
        </button>
      )}
    </div>
  );
}
