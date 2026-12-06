import { resolutionReasonLabel } from "@/components/finding-lifecycle";
import { TRIAGE_ROLE_HINT } from "@/components/finding-drawer/actions";
import { KeyVal, Panel } from "@/components/finding-drawer/primitives";
import type { FindingTriageItem } from "@/lib/api";
import { findingsTriageDetail, findingsTriageTitle, type FindingsLens } from "@/lib/findings-lens";
import { findingStatusLabel, formatFindingTimestamp, type EnrichedVuln } from "@/lib/findings-view";

function hasLifecycle(vuln: EnrichedVuln): boolean {
  return Boolean(vuln.first_seen || vuln.last_observed || vuln.last_seen || vuln.resolved_at || vuln.reopened_at)
    || typeof vuln.occurrence_count === "number" || typeof vuln.scan_count === "number";
}

function LifecyclePanel({ vuln }: { vuln: EnrichedVuln }) {
  const resolution = resolutionReasonLabel(vuln.resolution_reason);
  return (
    <Panel title="Lifecycle">
      <div className="space-y-2 text-xs text-ink-secondary">
        {vuln.first_seen ? <KeyVal label="First seen" value={formatFindingTimestamp(vuln.first_seen)} /> : null}
        {vuln.last_observed || vuln.last_seen ? <KeyVal label="Last observed" value={formatFindingTimestamp(vuln.last_observed ?? vuln.last_seen)} /> : null}
        {vuln.resolved_at ? <KeyVal label="Resolved" value={formatFindingTimestamp(vuln.resolved_at)} /> : null}
        {resolution ? <KeyVal label="Resolution" value={resolution} /> : null}
        {vuln.resolved_at && vuln.resolved_by_scan_id ? <KeyVal label="Resolved by scan" value={vuln.resolved_by_scan_id} /> : null}
        {vuln.stale ? <KeyVal label="Coverage" value="Stale: asset not re-checked recently, still open" /> : null}
        {vuln.last_resolved_at && !vuln.resolved_at ? <KeyVal label="Last resolved" value={formatFindingTimestamp(vuln.last_resolved_at)} /> : null}
        {vuln.reopened_at ? <KeyVal label="Reopened" value={formatFindingTimestamp(vuln.reopened_at)} /> : null}
        {typeof vuln.occurrence_count === "number" ? <KeyVal label="Findings in this issue" value={String(vuln.occurrence_count)} /> : null}
        {typeof vuln.scan_count === "number" ? <KeyVal label="Scans observed" value={String(vuln.scan_count)} /> : null}
      </div>
    </Panel>
  );
}

function DispositionPanel({ vuln, triage, lens }: { vuln: EnrichedVuln; triage: FindingTriageItem | undefined; lens: FindingsLens }) {
  return (
    <Panel title={findingsTriageTitle(lens)}>
      <div className="space-y-1.5 text-xs text-ink-secondary">
        {vuln.lifecycle_status ? <KeyVal label="Status" value={findingStatusLabel(vuln.lifecycle_status)} /> : null}
        {vuln.owner ? <KeyVal label="Owner" value={vuln.owner} /> : null}
        {vuln.sla_due_at ? <KeyVal label="SLA" value={formatFindingTimestamp(vuln.sla_due_at)} /> : null}
      </div>
      {triage ? (
        <div className="mt-3 grid gap-2 text-xs text-ink-secondary sm:grid-cols-2">
          <KeyVal label="Queue state" value={triage.queue_state} />
          <KeyVal label="Decision" value={triage.decision} />
          <KeyVal label="Assignee" value={triage.assignee || "unassigned"} />
          <KeyVal label="Created" value={formatFindingTimestamp(triage.created_at)} />
          {triage.reviewed_at ? <KeyVal label="Reviewed" value={formatFindingTimestamp(triage.reviewed_at)} /> : null}
          {triage.expires_at ? <KeyVal label="Expires" value={formatFindingTimestamp(triage.expires_at)} /> : null}
          {triage.justification ? <div className="sm:col-span-2"><KeyVal label="Justification" value={triage.justification} /></div> : null}
          {triage.decision_reason ? <div className="sm:col-span-2"><KeyVal label="Reason" value={triage.decision_reason} /></div> : null}
        </div>
      ) : (
        <p className="mt-2 text-xs text-ink-tertiary">No triage decision recorded for this finding/package pair.</p>
      )}
    </Panel>
  );
}

/** Lifecycle and triage decisions, only from what the finding and its triage record carry. */
export function HistoryTab({ vuln, triage, lens, canTriage }: { vuln: EnrichedVuln; triage: FindingTriageItem | undefined; lens: FindingsLens; canTriage: boolean }) {
  const lifecycle = hasLifecycle(vuln);
  const disposition = Boolean(triage || vuln.owner || vuln.sla_due_at || vuln.lifecycle_status);
  return (
    <div className="@container space-y-3">
      {lifecycle || disposition ? (
        <div className="grid items-start gap-3 @2xl:grid-cols-2">
          {lifecycle ? <LifecyclePanel vuln={vuln} /> : null}
          {disposition ? <DispositionPanel vuln={vuln} triage={triage} lens={lens} /> : null}
        </div>
      ) : (
        <p className="text-sm text-ink-secondary">No lifecycle or triage history recorded for this finding yet.</p>
      )}
      <p className="text-xs leading-5 text-ink-tertiary">
        {findingsTriageDetail(lens)}
        {canTriage ? "" : ` ${TRIAGE_ROLE_HINT}`}
      </p>
    </div>
  );
}
