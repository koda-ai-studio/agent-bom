"use client";

import { useId, useState, type ReactNode } from "react";
import { exposurePathKey, type ExposurePath } from "@/lib/exposure-path";
import { DetailTabs, type DetailTab } from "@/components/detail-tabs";
import {
  PathActivityPanel,
  PathCompromisePanel,
  PathConditionsPanel,
  PathImpactPanel,
  PathReachPanel,
} from "@/components/agent-investigation-questions";

type TabKey = "receipts" | "hops" | "conditions" | "compromise" | "impact" | "activity" | "relationships";

interface PathInvestigationTabsProps {
  path: ExposurePath;
  scanId?: string | undefined;
  onConnections: () => void;
  /** Hop-receipt proof for the selected path; omitted when the caller has none. */
  receipts?: ReactNode | undefined;
  /** Relationship proof and the evidence drawer. */
  relationships: ReactNode;
}

function availableTabs(hasReceipts: boolean, hasRelationships: boolean): DetailTab<TabKey>[] {
  return [
    ...(hasReceipts ? [{ key: "receipts" as const, label: "Receipts" }] : []),
    { key: "hops", label: "Hops" },
    { key: "conditions", label: "CVE conditions" },
    { key: "compromise", label: "Compromise" },
    { key: "impact", label: "Impact" },
    { key: "activity", label: "Activity" },
    ...(hasRelationships ? [{ key: "relationships" as const, label: "Evidence & relationships" }] : []),
  ];
}

function TabPanel({ active, props }: { active: TabKey; props: PathInvestigationTabsProps }) {
  const { path, scanId, onConnections, receipts, relationships } = props;
  // Panels with their own state restart for a new path; caller-owned slots keep theirs.
  const key = exposurePathKey(path);
  switch (active) {
    case "receipts": return <>{receipts}</>;
    case "hops": return <PathReachPanel key={key} path={path} onConnections={onConnections} />;
    case "conditions": return <PathConditionsPanel path={path} />;
    case "compromise": return <PathCompromisePanel key={key} path={path} />;
    case "impact": return <PathImpactPanel path={path} />;
    case "activity": return <PathActivityPanel key={key} path={path} scanId={scanId} />;
    case "relationships": return <>{relationships}</>;
  }
}

/** One tab bar for the selected path's evidence; only the active panel renders. */
export function PathInvestigationTabs(props: PathInvestigationTabsProps) {
  const idPrefix = `path-investigation-${useId().replaceAll(":", "")}`;
  const tabs = availableTabs(Boolean(props.receipts), Boolean(props.relationships));
  const [selected, setSelected] = useState<TabKey>(tabs[0]!.key);
  const active = tabs.some(tab => tab.key === selected) ? selected : tabs[0]!.key;
  return <section aria-label="Agent investigation questions" className="min-w-0 rounded-xl border border-outline bg-surface">
    <div className="flex items-end justify-between gap-3 border-b border-outline px-2">
      <DetailTabs tabs={tabs} value={active} onChange={setSelected} ariaLabel="Path investigation" idPrefix={idPrefix}
        className="-mb-px flex min-w-0 flex-nowrap gap-x-1 overflow-x-auto whitespace-nowrap sm:flex-wrap sm:overflow-visible" />
      <span className="hidden shrink-0 pb-2 text-xs text-ink-tertiary sm:inline">Selected path · snapshot evidence</span>
    </div>
    <div role="tabpanel" id={`${idPrefix}-panel`} aria-labelledby={`${idPrefix}-tab-${active}`} tabIndex={0}
      className="min-w-0 space-y-3 p-3 text-sm outline-none">
      <TabPanel active={active} props={props} />
    </div>
  </section>;
}
