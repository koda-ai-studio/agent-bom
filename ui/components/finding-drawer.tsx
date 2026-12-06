"use client";

import { useEffect, useState } from "react";

import type { FindingTriageItem } from "@/lib/api";
import { useAuthState } from "@/components/auth-provider";
import { DetailTabs } from "@/components/detail-tabs";
import { Drawer } from "@/components/drawer";
import { useFindingExploitStory } from "@/components/finding-exploit-story";
import { FindingActionRow, type TriageDecisionHandler } from "@/components/finding-drawer/actions";
import { FindingFactsGrid } from "@/components/finding-drawer/facts";
import { FindingSeverityChip, FindingTypeIcon } from "@/components/finding-drawer/header";
import { EvidenceTab } from "@/components/finding-drawer/tabs/evidence";
import { HistoryTab } from "@/components/finding-drawer/tabs/history";
import { OverviewTab } from "@/components/finding-drawer/tabs/overview";
import { RemediationTab } from "@/components/finding-drawer/tabs/remediation";
import { findingDrawerHeading } from "@/lib/finding-drawer-heading";
import type { FindingsLens } from "@/lib/findings-lens";
import type { EnrichedVuln } from "@/lib/findings-view";

type TabKey = "overview" | "remediation" | "evidence" | "history";

const TABS: { key: TabKey; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "remediation", label: "Remediation" },
  { key: "evidence", label: "Evidence" },
  { key: "history", label: "History" },
];

const TAB_ID = "finding-drawer";

/** Finding detail: summary header, actions and facts up top; detail in four tabs below. */
export function FindingDrawer({
  vuln,
  triage,
  triageBusy,
  onTriageDecision,
  onClose,
  lens = "ops",
  graphScanId,
}: {
  vuln: EnrichedVuln;
  triage: FindingTriageItem | undefined;
  triageBusy: boolean;
  onTriageDecision: TriageDecisionHandler;
  onClose: () => void;
  lens?: FindingsLens | undefined;
  /** The snapshot the findings page is pinned to; omitted means the current estate. */
  graphScanId?: string | undefined;
}) {
  const { hasCapability } = useAuthState();
  const canTriage = hasCapability("exceptions.manage");
  const story = useFindingExploitStory(vuln, graphScanId);
  const heading = findingDrawerHeading(vuln);
  const defaultTab: TabKey = lens === "trust" ? "evidence" : "overview";
  const [tab, setTab] = useState<TabKey>(defaultTab);

  useEffect(() => {
    setTab(lens === "trust" ? "evidence" : "overview");
  }, [lens, vuln.finding_id, vuln.id]);

  return (
    <Drawer
      open
      onClose={onClose}
      size="none"
      panelClassName="lg:w-[60vw] lg:min-w-[640px]"
      overlayClassName="bg-black/20"
      expandable
      ariaLabel={`Finding details for ${vuln.id}`}
      titleIcon={<FindingTypeIcon kind={heading.kind} severity={vuln.severity} />}
      title={heading.title}
      subtitle={<span className="break-all text-xs text-ink-tertiary">{heading.typeLine}</span>}
      headerAside={<FindingSeverityChip vuln={vuln} />}
      navigation={
        <div className="space-y-4">
          <FindingActionRow
            vuln={vuln}
            triage={triage}
            triageBusy={triageBusy}
            canTriage={canTriage}
            onTriageDecision={onTriageDecision}
            onRemediate={() => setTab("remediation")}
            graphScanId={graphScanId}
          />
          <FindingFactsGrid vuln={vuln} />
          <DetailTabs
            tabs={TABS.map((entry) => ({ ...entry, ...(entry.key === "history" && triage ? { badge: triage.queue_state } : {}) }))}
            value={tab}
            onChange={setTab}
            idPrefix={TAB_ID}
            ariaLabel="Finding detail views"
            scroll
          />
        </div>
      }
      bodyClassName="pt-4"
    >
      <div role="tabpanel" id={`${TAB_ID}-panel`} aria-labelledby={`${TAB_ID}-tab-${tab}`}>
        {tab === "overview" ? <OverviewTab vuln={vuln} graphScanId={graphScanId} story={story} /> : null}
        {tab === "remediation" ? <RemediationTab vuln={vuln} /> : null}
        {tab === "evidence" ? <EvidenceTab vuln={vuln} graphScanId={graphScanId} story={story} /> : null}
        {tab === "history" ? <HistoryTab vuln={vuln} triage={triage} lens={lens} canTriage={canTriage} /> : null}
      </div>
    </Drawer>
  );
}
