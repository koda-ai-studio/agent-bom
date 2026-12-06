"use client";

import { ChevronDown, ChevronUp } from "lucide-react";
import { createPortal } from "react-dom";
import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { useAuthState } from "@/components/auth-provider";
import { FindingColumnsChooser, useCompactFindingsLayout } from "@/components/findings/finding-columns-chooser";
import { FindingIdentityBlock, OccurrenceList } from "@/components/findings/finding-identity";
import { MobileFindingCard, PendingChip, verifyCommandFor, type FindingRowHandlers } from "@/components/findings/finding-mobile-card";
import { EvidenceCells } from "@/components/findings/finding-queue-cells";
import { FindingRowMenu, VerifyFixButton } from "@/components/findings/finding-row-actions";
import { FindingsBulkBar } from "@/components/findings/findings-bulk-bar";
import { FindingGroupHeader, FindingGroupingToggle } from "@/components/findings/findings-grouping";
import type { FindingTriageItem } from "@/lib/api";
import { FINDING_COLUMN_LABELS, defaultFindingColumns, readFindingColumns, writeFindingColumns, type FindingColumnKey, type FindingColumnPreferences, type FindingColumnProfile } from "@/lib/finding-columns";
import { downloadText, findingExportRecords, findingsToCsv } from "@/lib/finding-export";
import { groupFindingsOnPage, readFindingGrouping, writeFindingGrouping, type FindingGrouping } from "@/lib/finding-grouping";
import type { FindingsLens } from "@/lib/findings-lens";
import { vulnRowKey, type EnrichedVuln, type SortKey } from "@/lib/findings-view";
import { triageForFinding } from "@/lib/findings-workspace";

function SortButton({ label, field, current, dir, onClick }: { label: string; field: SortKey; current: SortKey; dir: "asc" | "desc"; onClick: (f: SortKey) => void }) {
  const active = current === field;
  return (
    <button onClick={() => onClick(field)} className={`flex items-center gap-0.5 text-xs font-medium uppercase tracking-wide transition-colors ${active ? "text-foreground" : "text-ink-tertiary hover:text-ink-secondary"}`}>
      {label}
      {active ? (dir === "desc" ? <ChevronDown className="h-3 w-3" /> : <ChevronUp className="h-3 w-3" />) : null}
    </button>
  );
}

function ariaSort(field: SortKey, current: SortKey, dir: "asc" | "desc"): "ascending" | "descending" | "none" {
  if (field !== current) return "none";
  return dir === "asc" ? "ascending" : "descending";
}

function ColumnHeader({ children }: { children: ReactNode }) {
  return <th scope="col" className="px-3 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-ink-tertiary">{children}</th>;
}

const COLUMN_WIDTH_REM: Record<FindingColumnKey, number> = {
  priority: 5.5, asset: 10, detection: 8, observed: 9.5, remediation: 10,
  reach: 12.5, owner: 10, controls: 11, disposition: 12, scope: 12,
};
const SELECT_REM = 2;
const ACTION_REM = 6.5;
/** Minimum width of the flexible Finding column. */
const FINDING_REM = 16;

function exceptionKey(vuln: EnrichedVuln): string {
  return `${vuln.id}:${vuln.packages[0] ?? ""}`;
}

function SelectAllBox({ checked, indeterminate, onChange }: { checked: boolean; indeterminate: boolean; onChange: () => void }) {
  const ref = useRef<HTMLInputElement | null>(null);
  useEffect(() => { if (ref.current) ref.current.indeterminate = indeterminate; }, [indeterminate]);
  return <input ref={ref} type="checkbox" checked={checked} onChange={onChange} aria-label="Select all findings on this page" />;
}

export function FindingsQueueTable({
  vulns, sortKey, sortDir, handleSort, pendingExceptions, onMarkFP, selectedId, onSelect,
  triageByKey = new Map(), controlsContainerId, columnProfile = "all",
}: {
  vulns: EnrichedVuln[];
  sortKey: SortKey;
  sortDir: "asc" | "desc";
  handleSort: (f: SortKey) => void;
  pendingExceptions: Set<string>;
  onMarkFP: (vulnId: string, packageName: string) => void | Promise<void>;
  selectedId: string | null;
  onSelect: (vulnId: string | null) => void;
  /** Retained for caller compatibility. The queue uses one column model. */
  showLifecycle?: boolean;
  lens?: FindingsLens;
  triageByKey?: ReadonlyMap<string, FindingTriageItem>;
  controlsContainerId?: string;
  columnProfile?: FindingColumnProfile;
}) {
  const { hasCapability } = useAuthState();
  const canManageExceptions = hasCapability("exceptions.manage");
  const compactLayout = useCompactFindingsLayout();
  const [preferences, setPreferences] = useState<FindingColumnPreferences>(() => defaultFindingColumns(columnProfile));
  const [grouping, setGrouping] = useState<FindingGrouping>("none");
  useLayoutEffect(() => { setPreferences(readFindingColumns(columnProfile)); setGrouping(readFindingGrouping(columnProfile)); }, [columnProfile]);
  const [controlsContainer, setControlsContainer] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => { setControlsContainer(controlsContainerId ? document.getElementById(controlsContainerId) : null); }, [controlsContainerId]);
  const columns = preferences.order.filter((key) => !preferences.hidden.includes(key));
  const updateColumns = (next: FindingColumnPreferences) => { setPreferences(next); writeFindingColumns(next, columnProfile); };
  const updateGrouping = (next: FindingGrouping) => { setGrouping(next); writeFindingGrouping(next, columnProfile); };

  const [expandedOccurrences, setExpandedOccurrences] = useState<Set<string>>(new Set());
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const toggleIn = (setter: typeof setChecked, key: string) => setter((current) => {
    const next = new Set(current);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const pageKeys = useMemo(() => vulns.map(vulnRowKey), [vulns]);
  useEffect(() => {
    const present = new Set(pageKeys);
    setChecked((current) => {
      const kept = [...current].filter((key) => present.has(key));
      return kept.length === current.size ? current : new Set(kept);
    });
  }, [pageKeys]);
  const selectedRows = vulns.filter((vuln) => checked.has(vulnRowKey(vuln)));
  const requestable = selectedRows.filter((vuln) => !pendingExceptions.has(exceptionKey(vuln)));
  const allChecked = vulns.length > 0 && selectedRows.length === vulns.length;
  const toggleAll = () => setChecked(allChecked ? new Set() : new Set(pageKeys));
  const stamp = () => new Date().toISOString().slice(0, 10);
  const requestExceptions = async () => {
    setBulkBusy(true);
    try {
      for (const vuln of requestable) await onMarkFP(vuln.id, vuln.packages[0] ?? "");
    } finally { setBulkBusy(false); }
  };

  const groups = useMemo(() => groupFindingsOnPage(vulns, grouping), [vulns, grouping]);
  const grouped = grouping !== "none";

  const handlersFor = (vuln: EnrichedVuln): FindingRowHandlers => {
    const rowKey = vulnRowKey(vuln);
    return {
      selected: selectedId === rowKey || selectedId === vuln.id,
      checked: checked.has(rowKey),
      onCheck: () => toggleIn(setChecked, rowKey),
      onSelect: () => onSelect(rowKey),
      onMarkFP: () => onMarkFP(vuln.id, vuln.packages[0] ?? ""),
      canMarkFalsePositive: canManageExceptions,
      pendingException: pendingExceptions.has(exceptionKey(vuln)),
      occurrencesExpanded: expandedOccurrences.has(rowKey),
      onToggleOccurrences: () => toggleIn(setExpandedOccurrences, rowKey),
    };
  };

  const controls = (
    <div className="flex flex-wrap items-center gap-2">
      <FindingGroupingToggle value={grouping} onChange={updateGrouping} />
      <FindingColumnsChooser profile={columnProfile} preferences={preferences} onChange={updateColumns} />
    </div>
  );
  const colSpan = columns.length + 3;

  const renderRow = (vuln: EnrichedVuln, groupKey: string) => {
    const handlers = handlersFor(vuln);
    const verify = verifyCommandFor(vuln);
    return (
      <Fragment key={`${groupKey}:${vulnRowKey(vuln)}`}>
        <tr
          className={`cursor-pointer transition-colors ${handlers.selected ? "bg-surface ring-1 ring-inset ring-[color:var(--border-strong)]" : handlers.checked ? "bg-surface/70" : "hover:bg-surface"}`}
          onClick={handlers.onSelect}
        >
          <td className="py-2.5 pl-3 pr-0" onClick={(event) => event.stopPropagation()}>
            <input type="checkbox" checked={handlers.checked} onChange={handlers.onCheck} aria-label={`Select ${vuln.id}`} className="mt-0.5" />
          </td>
          <td className="px-3 py-2.5">
            <FindingIdentityBlock vuln={vuln} onOpen={handlers.onSelect} occurrencesExpanded={handlers.occurrencesExpanded} onToggleOccurrences={handlers.onToggleOccurrences} />
          </td>
          <EvidenceCells vuln={vuln} columns={columns} triage={triageForFinding(vuln, triageByKey)} onSelect={handlers.onSelect} />
          <td className="px-2 py-2.5">
            <div className="flex flex-wrap items-center justify-end gap-1">
              {verify ? <VerifyFixButton command={verify} /> : null}
              {handlers.pendingException ? <PendingChip /> : null}
              <FindingRowMenu findingId={vuln.id} onInvestigate={handlers.onSelect} onRequestException={handlers.onMarkFP}
                canRequestException={canManageExceptions} exceptionPending={handlers.pendingException} />
            </div>
          </td>
        </tr>
        {handlers.occurrencesExpanded ? (
          <tr className="bg-surface/45"><td colSpan={colSpan} className="px-10 py-3"><OccurrenceList vuln={vuln} /></td></tr>
        ) : null}
      </Fragment>
    );
  };

  return (
    <div className="rounded-xl border border-outline">
      {controlsContainer ? createPortal(controls, controlsContainer) : <div className="flex justify-end border-b border-outline px-3 py-2">{controls}</div>}
      {selectedRows.length > 0 ? (
        <FindingsBulkBar
          count={selectedRows.length}
          requestable={requestable.length}
          canRequestException={canManageExceptions}
          busy={bulkBusy}
          onExportCsv={() => downloadText(findingsToCsv(findingExportRecords(selectedRows)), `findings-selected-${stamp()}.csv`, "text/csv")}
          onExportJson={() => downloadText(JSON.stringify(findingExportRecords(selectedRows), null, 2), `findings-selected-${stamp()}.json`, "application/json")}
          onRequestException={() => { void requestExceptions(); }}
          onClear={() => setChecked(new Set())}
        />
      ) : null}
      {grouped ? (
        <p className="border-b border-outline px-3 py-1.5 text-[11px] text-ink-tertiary">
          Grouped within this page ({vulns.length.toLocaleString()} rows). Counts above cover the whole query.
          {grouping === "agent" ? " A finding that affects several agents appears under each." : ""}
        </p>
      ) : null}
      {compactLayout ? (
        <div className="divide-y divide-outline overflow-hidden rounded-b-xl bg-background">
          {groups.map((group) => {
            const expanded = !collapsedGroups.has(group.key);
            return (
              <section key={group.key} aria-label={grouped ? group.label : undefined}>
                {grouped ? <div className="bg-surface"><FindingGroupHeader group={group} expanded={expanded} onToggle={() => toggleIn(setCollapsedGroups, group.key)} /></div> : null}
                {expanded ? (
                  <div className="divide-y divide-outline">
                    {group.rows.map((vuln) => (
                      <MobileFindingCard key={`${group.key}:${vulnRowKey(vuln)}`} vuln={vuln} columns={columns}
                        triage={triageForFinding(vuln, triageByKey)} handlers={handlersFor(vuln)} />
                    ))}
                  </div>
                ) : null}
              </section>
            );
          })}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-b-xl">
          <table className="w-full table-fixed text-sm [&_td]:align-top" style={{ minWidth: `${FINDING_REM + SELECT_REM + ACTION_REM + columns.reduce((total, key) => total + COLUMN_WIDTH_REM[key], 0)}rem` }}>
            <colgroup>
              <col style={{ width: `${SELECT_REM}rem` }} />
              <col />
              {columns.map((key) => <col key={key} style={{ width: `${COLUMN_WIDTH_REM[key]}rem` }} />)}
              <col style={{ width: `${ACTION_REM}rem` }} />
            </colgroup>
            <caption className="sr-only">Findings and supporting evidence</caption>
            <thead className="border-b border-outline bg-surface">
              <tr>
                <th scope="col" className="py-2.5 pl-3 pr-0 text-left">
                  <SelectAllBox checked={allChecked} indeterminate={selectedRows.length > 0 && !allChecked} onChange={toggleAll} />
                </th>
                <ColumnHeader>Finding</ColumnHeader>
                {columns.map((key) => key === "priority" ? (
                  <th key={key} scope="col" aria-sort={ariaSort("severity", sortKey, sortDir)} className="px-3 py-2.5 text-left">
                    <SortButton label="Priority" field="severity" current={sortKey} dir={sortDir} onClick={handleSort} />
                  </th>
                ) : <ColumnHeader key={key}>{FINDING_COLUMN_LABELS[key]}</ColumnHeader>)}
                <th scope="col" className="px-3 py-2.5 text-right text-xs font-medium uppercase tracking-wide text-ink-tertiary">Action</th>
              </tr>
            </thead>
            {groups.map((group) => {
              const expanded = !collapsedGroups.has(group.key);
              return (
                <tbody key={group.key} className="divide-y divide-outline border-b border-outline bg-background last:border-b-0">
                  {grouped ? (
                    <tr className="bg-surface">
                      <th scope="colgroup" colSpan={colSpan} className="p-0 text-left font-normal">
                        <FindingGroupHeader group={group} expanded={expanded} onToggle={() => toggleIn(setCollapsedGroups, group.key)} />
                      </th>
                    </tr>
                  ) : null}
                  {expanded ? group.rows.map((vuln) => renderRow(vuln, group.key)) : null}
                </tbody>
              );
            })}
          </table>
        </div>
      )}
      {vulns.length === 0 && <div className="px-4 py-8 text-center text-sm text-ink-tertiary">No findings match the selected filters.</div>}
    </div>
  );
}
