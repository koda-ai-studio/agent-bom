"use client";

import type { ReactNode } from "react";

import { lifecycleSummary } from "@/components/finding-lifecycle";
import { FindingIdentityBlock, OccurrenceList } from "@/components/findings/finding-identity";
import {
  ControlEvidence, DetectionEvidence, DispositionEvidence, ObservedEvidence, OwnerEvidence, QUIET, ReachSummaryLine,
  SeverityChip, affectedScope, reachText,
} from "@/components/findings/finding-queue-cells";
import { FindingRowMenu, VerifyFixButton } from "@/components/findings/finding-row-actions";
import { QuietDash } from "@/components/findings/quiet-dash";
import type { FindingTriageItem } from "@/lib/api";
import { FINDING_COLUMN_LABELS, type FindingColumnKey } from "@/lib/finding-columns";
import type { EnrichedVuln } from "@/lib/findings-view";
import { packageVersionLabel } from "@/lib/package-version-label";

function firstTwoWithRemainder(items: string[]): string {
  const head = items.slice(0, 2).join(", ");
  return items.length > 2 ? `${head} +${items.length - 2} more` : head;
}

export interface FindingRowHandlers {
  selected: boolean;
  checked: boolean;
  onCheck: () => void;
  onSelect: () => void;
  onMarkFP: () => void | Promise<void>;
  canMarkFalsePositive: boolean;
  pendingException: boolean;
  occurrencesExpanded: boolean;
  onToggleOccurrences: () => void;
}

export function verifyCommandFor(vuln: EnrichedVuln): string | undefined {
  return vuln.remediation_items.find((item) => item.verify_command)?.verify_command ?? undefined;
}

export function MobileFindingCard({ vuln, columns, triage, handlers }: {
  vuln: EnrichedVuln;
  columns: FindingColumnKey[];
  triage: FindingTriageItem | undefined;
  handlers: FindingRowHandlers;
}) {
  const scope = affectedScope(vuln);
  const asset = firstTwoWithRemainder([...vuln.packages.map((name, index) => index === 0 ? packageVersionLabel(vuln) : name), ...vuln.agents, ...vuln.affected_servers]);
  const reach = reachText(vuln);
  const verify = verifyCommandFor(vuln);
  const fields: Record<FindingColumnKey, ReactNode> = {
    priority: <SeverityChip vuln={vuln} />,
    asset: asset || <QuietDash reason={QUIET.asset} />,
    detection: <DetectionEvidence vuln={vuln} />,
    observed: <ObservedEvidence vuln={vuln} />,
    remediation: vuln.fixed_version ? [`Upgrade ${vuln.fixed_version}`, lifecycleSummary(vuln)].filter(Boolean).join(" · ") : <QuietDash reason={QUIET.fix} />,
    reach: reach || findingHasReach(vuln) ? <span className="flex flex-col gap-0.5">{reach}<ReachSummaryLine vuln={vuln} /></span> : <QuietDash reason={QUIET.reach} />,
    owner: <OwnerEvidence vuln={vuln} triage={triage} />,
    controls: <ControlEvidence vuln={vuln} />,
    disposition: <DispositionEvidence triage={triage} />,
    scope: scope.join(", ") || <QuietDash reason={QUIET.scope} />,
  };

  return (
    <article className={`p-3 ${handlers.selected ? "bg-surface ring-1 ring-inset ring-[color:var(--border-strong)]" : ""}`}>
      <div className="flex items-start gap-2">
        <input type="checkbox" checked={handlers.checked} onChange={handlers.onCheck} aria-label={`Select ${vuln.id}`} className="mt-1 shrink-0" />
        <div className="min-w-0 flex-1">
          <FindingIdentityBlock vuln={vuln} onOpen={handlers.onSelect} occurrencesExpanded={handlers.occurrencesExpanded} onToggleOccurrences={handlers.onToggleOccurrences} />
        </div>
        <FindingRowMenu findingId={vuln.id} onInvestigate={handlers.onSelect} onRequestException={handlers.onMarkFP}
          canRequestException={handlers.canMarkFalsePositive} exceptionPending={handlers.pendingException} />
      </div>
      {handlers.occurrencesExpanded ? <div className="mt-2"><OccurrenceList vuln={vuln} /></div> : null}
      <dl className="mt-3 grid min-w-0 grid-cols-2 gap-x-3 gap-y-2 text-xs">
        {columns.map((key) => (
          <div key={key} className="min-w-0">
            <dt className="text-[10px] font-medium uppercase tracking-wide text-ink-tertiary">{FINDING_COLUMN_LABELS[key]}</dt>
            <dd className="mt-0.5 break-words text-ink-secondary">{fields[key]}</dd>
          </div>
        ))}
      </dl>
      {verify || handlers.pendingException ? (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {verify ? <VerifyFixButton command={verify} /> : null}
          {handlers.pendingException ? <PendingChip /> : null}
        </div>
      ) : null}
    </article>
  );
}

function findingHasReach(vuln: EnrichedVuln): boolean {
  return vuln.agents.length > 0 || vuln.exposed_credentials.length > 0;
}

export function PendingChip() {
  return <span className="whitespace-nowrap rounded border border-outline bg-surface-elevated px-1.5 py-0.5 text-[11px] text-ink-secondary">Approval pending</span>;
}
