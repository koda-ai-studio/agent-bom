"use client";

import { useEffect, useId, useRef, useState, type ReactNode, type ComponentProps } from "react";
import { layerSelection } from "@/components/graph-filter-groups";
import { RotateCcw, SlidersHorizontal, X } from "lucide-react";
import {
  FilterPanel,
  graphScopeLabelForFilters,
  graphScopePresetForFilters,
  createImmediateGraphFilters,
  createFocusedGraphFilters,
  createExpandedGraphFilters,
  createCloudEstateGraphFilters,
  createRepositoryGraphFilters,
  createEnvironmentGraphFilters,
  createAssetLifecycleDriftGraphFilters,
} from "@/components/lineage-filter";

type Props = Pick<
  ComponentProps<typeof FilterPanel>,
  "filters" | "onChange" | "agentNames" | "validValues" | "onReset" | "traversalExtra"
> & { estateSummary?: boolean; focusedPath?: boolean; children?: ReactNode; actions?: ReactNode };

/** One canonical filter model drives both this control and shareable graph URLs. */
export function GraphViewControls({ filters, onChange, agentNames, validValues, onReset, traversalExtra, estateSummary = false, focusedPath = false, children, actions }: Props) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<"filters" | "evidence">("filters");
  const panelId = useId();
  const titleId = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const sheet = useRef<HTMLDivElement>(null);
  const controls = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!open) return;
    sheet.current?.focus();
    const close = (event: KeyboardEvent) => { if (event.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    // Working anywhere else on the page puts the sheet away; its own toolbar (toggle, reset) keeps it open.
    const outside = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (target && !sheet.current?.contains(target) && !controls.current?.contains(target)) setOpen(false);
    };
    window.addEventListener("keydown", close);
    document.addEventListener("pointerdown", outside);
    return () => { window.removeEventListener("keydown", close); document.removeEventListener("pointerdown", outside); };
  }, [open]);
  const selected = graphScopePresetForFilters(filters);
  const agent = filters.agentName ?? agentNames[0] ?? null;
  const context = estateSummary ? (
    <span>Estate summary · {filters.severity ? `${filters.severity}+ severity` : "all severities"}. Choose a view or layer to open filtered topology.</span>
  ) : focusedPath ? (
    <span>Focused path · all hop layers shown. Choose a view or layer to return to filtered topology.</span>
  ) : null;
  const presets = [
    { id: "immediate", label: "Immediate", create: () => createImmediateGraphFilters(agent) },
    { id: "relevant", label: "Relevant paths", create: () => createFocusedGraphFilters(agent) },
    { id: "expanded", label: "Expanded topology", create: () => createExpandedGraphFilters(null) },
    { id: "cloudEstate", label: "Cloud estate", create: createCloudEstateGraphFilters },
    { id: "repository", label: "Repository", create: createRepositoryGraphFilters },
    { id: "environment", label: "Environment", create: createEnvironmentGraphFilters },
    { id: "assetDrift", label: "Asset lifecycle drift", create: () => createAssetLifecycleDriftGraphFilters(filters.agentName) },
  ];

  return (
    <section ref={controls} aria-label="Graph view and layers" className="border-b border-outline" data-testid="graph-view-controls">
      <div className="flex flex-wrap items-start gap-2 py-1 max-sm:gap-1 max-sm:py-0.5">
        <button
          type="button"
          ref={trigger}
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => setOpen(!open)}
          className="flex min-h-[38px] items-center gap-2 rounded-lg px-2 py-1.5 text-xs font-medium max-sm:px-1.5 text-foreground hover:bg-surface-muted focus-visible:outline focus-visible:outline-2 focus-visible:outline-emerald-500"
        >
          <SlidersHorizontal className="h-3.5 w-3.5 max-sm:hidden" aria-hidden="true" />
          View &amp; layers
        </button>
        {(!open || !context || tab === "evidence") && <div className="sr-only" aria-label="Active graph filters">
          {context ?? <>
          <span>{graphScopeLabelForFilters(filters)}</span>
          <span>Layers {layerSelection(filters, validValues?.layers)}</span>
          {filters.severity && <span>{filters.severity}+ severity</span>}
          {filters.relationshipScope !== "all" && <span>{filters.relationshipScope} relationships</span>}
          {filters.runtimeMode !== "all" && <span>{filters.runtimeMode} evidence</span>}
          {filters.vulnOnly && <span>Vulnerable only</span>}
          <span>Depth {filters.maxDepth} · {filters.pageSize} ranked nodes</span>
          </>}
        </div>}
        <button type="button" onClick={onReset} className="graph-chip-neutral inline-flex min-h-[38px] items-center text-xs" aria-label="Reset view" title="Reset view">
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="sr-only">Reset view</span>
        </button>
        {actions}
      </div>
      {open && (
        // A filter sheet beside the graph, as a left rail on desktop and a bottom sheet on a phone: the graph and toolbar stay in view.
        <div id={panelId} ref={sheet} tabIndex={-1} role="dialog" aria-modal="false" aria-labelledby={titleId} data-testid="graph-view-sheet"
          className="fixed bottom-0 left-0 top-16 z-50 flex w-[400px] flex-col border-r border-outline bg-surface shadow-2xl outline-none max-sm:top-auto max-sm:h-[70dvh] max-sm:w-full max-sm:rounded-t-xl max-sm:border-r-0 max-sm:border-t">
          <div className="flex items-center justify-between gap-2 border-b border-outline px-4 py-3">
            <h2 id={titleId} className="text-sm font-semibold text-foreground">View &amp; layers</h2>
            <button type="button" onClick={() => { setOpen(false); trigger.current?.focus(); }} aria-label="Close view and layers" className="rounded-md p-1.5 text-ink-secondary hover:bg-surface-muted hover:text-foreground">
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
          {children && <div role="tablist" aria-label="View & layers sections" className="flex gap-1 border-b border-outline px-4">
            {(["filters", "evidence"] as const).map(id => (
              <button key={id} type="button" role="tab" id={`${titleId}-tab-${id}`} aria-selected={tab === id} aria-controls={`${titleId}-panel`} onClick={() => setTab(id)}
                className={`-mb-px border-b-2 px-2 py-2 text-xs ${tab === id ? "border-emerald-500 font-medium text-foreground" : "border-transparent text-ink-secondary hover:text-foreground"}`}>
                {id === "filters" ? "Filters" : "Evidence & export"}
              </button>
            ))}
          </div>}
          <div id={`${titleId}-panel`} role={children ? "tabpanel" : undefined} aria-labelledby={children ? `${titleId}-tab-${tab}` : undefined} className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-4">
            {tab === "filters" || !children ? <>
              {context && <p aria-label="Active graph filters" className="rounded-lg bg-surface-muted px-3 py-2 text-xs text-ink-secondary">{context}</p>}
              <section aria-labelledby={`${titleId}-views`} className="space-y-1.5">
                <h3 id={`${titleId}-views`} className="text-[10px] uppercase tracking-[0.2em] text-ink-tertiary">View</h3>
                <div className="flex flex-wrap gap-1" aria-label="Graph scope presets">
                  {presets.map(preset => (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={selected === preset.id}
                      onClick={() => onChange(preset.create())}
                      className={`rounded-full border px-2.5 py-0.5 text-[11px] ${selected === preset.id ? "border-emerald-500 bg-emerald-500/10 text-foreground" : "border-outline text-ink-secondary hover:text-foreground"}`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </section>
              <FilterPanel
                filters={filters}
                onChange={onChange}
                agentNames={agentNames}
                {...(validValues ? { validValues } : {})}
                variant="panel"
                initialLayersOpen
                traversalExtra={traversalExtra}
              />
              <p className="text-[11px] text-ink-tertiary">
                Hidden layers and bounded pages can omit context; these controls do not change stored evidence.
              </p>
            </> : children}
          </div>
        </div>
      )}
    </section>
  );
}
