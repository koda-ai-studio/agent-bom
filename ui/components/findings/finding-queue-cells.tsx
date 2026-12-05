"use client";

import { Fragment, type ReactNode } from "react";

import { FindingAffectedAgents } from "@/components/finding-affected-agents";
import { LifecycleDate, lifecycleSummary } from "@/components/finding-lifecycle";
import { QuietDash } from "@/components/findings/quiet-dash";
import { severityColor, severitySourceLabel, severityText, type FindingTriageItem } from "@/lib/api";
import type { GraphReachabilityNotAssessedReason } from "@/lib/api-contracts/findings";
import { ASSET_BASE } from "@/lib/asset-base";
import { humanizeEnum } from "@/lib/enum-labels";
import type { FindingColumnKey } from "@/lib/finding-columns";
import { findingHolder } from "@/lib/finding-holder";
import { findingReachSummary } from "@/lib/finding-row-display";
import { findingStatusClass, formatFindingTimestamp, formatSlaDue, type EnrichedVuln } from "@/lib/findings-view";
import { controlLabels } from "@/lib/findings-workspace";
import { readableNodeId } from "@/lib/node-id-tail";
import { formatProbabilityPercent } from "@/lib/probability-format";
import { packageVersionLabel } from "@/lib/package-version-label";
import { reachabilitySource, reachabilitySourceLabel } from "@/lib/reachability-source";

export const NOT_ASSESSED: Record<GraphReachabilityNotAssessedReason, { label: string; title: string }> = {
  path_budget: { label: "Not assessed (budget)", title: "The snapshot's path search stopped at its budget before reaching this finding; reachability is unknown, not unreachable." },
  graph_refreshing: { label: "Not assessed (refreshing)", title: "The current graph is being prepared; reachability is unknown until it finishes." },
};

export const QUIET = {
  fix: "No fixed version is recorded by the advisory",
  sla: "No SLA due date is recorded for this finding",
  attestation: "No OpenVEX attestation yet: record a not_affected decision with a justification",
  controls: "No control mapping is recorded; open Compliance to map one",
  scope: "No package, agent or MCP server is recorded",
  asset: "No package is recorded for this finding",
  reach: "No reachability or exploit intelligence is recorded",
  source: "Detection source not recorded",
  type: "Finding type not recorded",
} as const;

const BADGE = "rounded px-1.5 py-0.5 font-mono text-xs border";

function ReachabilityBadge({ vuln }: { vuln: EnrichedVuln }) {
  const source = reachabilitySource(vuln);
  if (vuln.graph_reachable === true) {
    const hops = vuln.graph_min_hop_distance;
    const hopLabel = typeof hops === "number" && hops > 0 ? ` · ${hops} hop${hops === 1 ? "" : "s"}` : "";
    const title = source
      ? `An inbound graph path from ${readableNodeId(source)} reaches this finding (via ${reachabilitySourceLabel(source)})`
      : "An inbound graph path reaches this finding";
    return (
      <span title={title}
        className={`${BADGE} whitespace-nowrap border-[color:var(--severity-medium-border)] bg-[color:var(--severity-medium-bg)] text-[color:var(--severity-medium)]`}>
        Reachable{hopLabel}
      </span>
    );
  }
  if (vuln.graph_reachable === false) {
    return <span title="Package is in inventory but no agent traversal reaches it" className={`${BADGE} border-outline bg-surface text-ink-tertiary`}>Unreachable</span>;
  }
  const reason = vuln.graph_reachability_not_assessed_reason;
  const notAssessed = reason ? NOT_ASSESSED[reason] : undefined;
  if (!notAssessed) return null;
  return <span title={notAssessed.title} className={`${BADGE} border-dashed border-outline bg-surface text-ink-secondary`}>{notAssessed.label}</span>;
}

function exploitText(vuln: EnrichedVuln): string | null {
  if (typeof vuln.epss_score === "number" && Number.isFinite(vuln.epss_score)) return `EPSS ${(vuln.epss_score * 100).toFixed(1)}%`;
  if (typeof vuln.cvss_score === "number" && Number.isFinite(vuln.cvss_score)) return `CVSS ${vuln.cvss_score.toFixed(1)}`;
  return null;
}

export function isKev(vuln: EnrichedVuln): boolean {
  return Boolean(vuln.is_kev ?? vuln.cisa_kev);
}

export function ReachSummaryLine({ vuln }: { vuln: EnrichedVuln }) {
  const summary = findingReachSummary(vuln);
  if (!summary) return null;
  return <span title={summary.title} className="cursor-help text-[11px] text-ink-secondary underline decoration-dotted underline-offset-2">{summary.label}</span>;
}

function ReachCell({ vuln }: { vuln: EnrichedVuln }) {
  const exploit = exploitText(vuln);
  const badge = vuln.graph_reachable != null || vuln.graph_reachability_not_assessed_reason;
  const empty = !badge && !isKev(vuln) && !exploit && !findingReachSummary(vuln);
  if (empty) return <QuietDash reason={QUIET.reach} />;
  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex flex-wrap items-center gap-1">
        <ReachabilityBadge vuln={vuln} />
        {isKev(vuln) ? <span className={`${BADGE} border-[color:var(--severity-critical-border)] bg-[color:var(--severity-critical-bg)] text-[color:var(--severity-critical)]`}>KEV</span> : null}
      </div>
      {exploit || findingReachSummary(vuln) ? (
        <span className="flex flex-wrap items-center gap-x-1.5 text-[11px] text-ink-secondary">
          {exploit ? <span className="font-mono">{exploit}</span> : null}
          {exploit && findingReachSummary(vuln) ? <span aria-hidden="true" className="text-ink-tertiary">·</span> : null}
          <ReachSummaryLine vuln={vuln} />
        </span>
      ) : null}
    </div>
  );
}

function ObservationDate({ label, value }: { label: string; value: string | null | undefined }) {
  if (!value || Number.isNaN(Date.parse(value))) return <span>{label}: <QuietDash reason={`${label} observation not recorded`} /></span>;
  const exact = formatFindingTimestamp(value);
  const date = new Date(value).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  return <time dateTime={value} title={exact} aria-label={`${label}: ${exact}`} className="whitespace-nowrap">{label}: {date}</time>;
}

export function ObservedEvidence({ vuln }: { vuln: EnrichedVuln }) {
  return (
    <span className="flex flex-col gap-1">
      <ObservationDate label="First" value={vuln.first_seen} />
      <ObservationDate label="Last" value={vuln.last_observed ?? vuln.last_seen} />
      <LifecycleDate label="Resolved" value={vuln.resolved_at} />
      <LifecycleDate label="Reopened" value={vuln.reopened_at} />
    </span>
  );
}

export function DetectionEvidence({ vuln }: { vuln: EnrichedVuln }) {
  return (
    <span className="flex flex-col gap-1 break-words">
      <span>Source: {vuln.detection_source ? humanizeEnum(vuln.detection_source) : <QuietDash reason={QUIET.source} />}</span>
      <span>Type: {vuln.finding_type ? humanizeEnum(vuln.finding_type) : <QuietDash reason={QUIET.type} />}</span>
    </span>
  );
}

export function SeverityChip({ vuln }: { vuln: EnrichedVuln }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-xs font-medium ${severityColor(vuln.severity)}`} title={`Severity source: ${severitySourceLabel(vuln.severity_source) || "unreported"}`}>
      {severityText(vuln.severity, vuln)}
    </span>
  );
}

/** Lifecycle line for a queue row: silent for a plain open finding, since the status filter already says so. */
export function queueLifecycleLine(vuln: EnrichedVuln): string | null {
  if (vuln.lifecycle_status === "open") return vuln.stale ? "Stale" : null;
  return lifecycleSummary(vuln);
}

export function RemediationEvidence({ vuln }: { vuln: EnrichedVuln }) {
  const lifecycle = queueLifecycleLine(vuln);
  return (
    <div className="flex flex-col gap-1 text-xs">
      {vuln.fixed_version ? <span className="font-mono text-[color:var(--status-success)]">Upgrade {vuln.fixed_version}</span> : <QuietDash reason={QUIET.fix} />}
      {lifecycle ? <span className="text-ink-secondary">{lifecycle}</span> : null}
    </div>
  );
}

export function OwnerEvidence({ vuln, triage }: { vuln: EnrichedVuln; triage: FindingTriageItem | undefined }) {
  const sla = formatSlaDue(vuln.sla_due_at);
  return (
    <div className="flex flex-col gap-1 text-xs">
      <span className="text-ink-secondary">{vuln.owner || triage?.assignee || "Unassigned"}</span>
      {sla ? (
        <span className={sla.overdue ? "font-medium text-[color:var(--status-danger)]" : "text-ink-tertiary"} title={`SLA due ${sla.absolute}`}>{sla.label}</span>
      ) : <QuietDash reason={QUIET.sla} />}
    </div>
  );
}

export function ControlEvidence({ vuln }: { vuln: EnrichedVuln }) {
  const tags = controlLabels(vuln);
  if (tags.length === 0) {
    return (
      <a href={`${ASSET_BASE}/compliance`} onClick={(event) => event.stopPropagation()} data-quiet-dash="" title={QUIET.controls} aria-label={QUIET.controls} className="text-ink-tertiary hover:text-ink-secondary">—</a>
    );
  }
  return (
    <div className="flex max-w-[16rem] flex-wrap gap-1">
      {tags.slice(0, 2).map((tag) => <span key={tag} className="rounded border border-outline bg-surface-elevated px-1.5 py-0.5 text-[11px] text-ink-secondary">{tag}</span>)}
      {tags.length > 2 ? <span className="text-[11px] text-ink-tertiary" title={tags.join(", ")}>+{tags.length - 2}</span> : null}
    </div>
  );
}

export function DispositionEvidence({ triage }: { triage: FindingTriageItem | undefined }) {
  return (
    <div className="flex flex-col items-start gap-1">
      <span className={`rounded border px-2 py-0.5 text-xs font-medium ${findingStatusClass(triage?.queue_state)}`}>{triage?.decision?.replaceAll("_", " ") || "Not reviewed"}</span>
      {triage?.vex_eligible ? <span className="text-[11px] text-[color:var(--status-success)]">OpenVEX ready</span> : <QuietDash reason={QUIET.attestation} />}
    </div>
  );
}

export function affectedScope(vuln: EnrichedVuln): string[] {
  return [...vuln.packages, ...vuln.agents, ...vuln.affected_servers];
}

function ScopeEvidence({ vuln }: { vuln: EnrichedVuln }) {
  const scope = affectedScope(vuln);
  if (scope.length === 0) return <QuietDash reason={QUIET.scope} />;
  return <span className="block max-w-[14rem] truncate" title={scope.join(", ")}>{scope.slice(0, 2).join(", ")}{scope.length > 2 ? ` +${scope.length - 2}` : ""}</span>;
}

function AssetEvidence({ vuln, onSelect }: { vuln: EnrichedVuln; onSelect: () => void }) {
  const holder = findingHolder(vuln);
  return (
    <div className="flex flex-col gap-1 text-xs">
      {vuln.packages[0] ? (
        <a href={`${ASSET_BASE}/findings?q=${encodeURIComponent(vuln.packages[0])}`} onClick={(event) => event.stopPropagation()} title={packageVersionLabel(vuln)}
          className="line-clamp-2 font-mono text-ink-secondary underline decoration-dotted underline-offset-2 [overflow-wrap:anywhere] transition hover:text-foreground">
          {packageVersionLabel(vuln)}
        </a>
      ) : <QuietDash reason={QUIET.asset} />}
      {vuln.agents.length > 0 ? <FindingAffectedAgents findingId={vuln.id} agents={vuln.agents} onOpenFinding={onSelect} />
        : holder.kind === "none" ? null : <span className="text-ink-tertiary" title={holder.title}>{holder.label}</span>}
    </div>
  );
}

/** Evidence cells for the visible columns, in the user's column order. */
export function EvidenceCells({ vuln, columns, triage, onSelect }: {
  vuln: EnrichedVuln;
  columns: FindingColumnKey[];
  triage: FindingTriageItem | undefined;
  onSelect: () => void;
}) {
  const cell = (content: ReactNode, className = "") => <td className={`px-3 py-2.5 ${className}`}>{content}</td>;
  const cells: Record<FindingColumnKey, ReactNode> = {
    priority: cell(<SeverityChip vuln={vuln} />),
    asset: cell(<AssetEvidence vuln={vuln} onSelect={onSelect} />),
    detection: cell(<DetectionEvidence vuln={vuln} />, "text-xs text-ink-secondary"),
    observed: cell(<ObservedEvidence vuln={vuln} />, "text-xs text-ink-secondary"),
    remediation: cell(<RemediationEvidence vuln={vuln} />),
    reach: cell(<ReachCell vuln={vuln} />),
    owner: cell(<OwnerEvidence vuln={vuln} triage={triage} />),
    controls: cell(<ControlEvidence vuln={vuln} />),
    disposition: cell(<DispositionEvidence triage={triage} />),
    scope: cell(<ScopeEvidence vuln={vuln} />, "text-xs text-ink-secondary"),
  };
  return <>{columns.map((key) => <Fragment key={key}>{cells[key]}</Fragment>)}</>;
}

/** Text form of the reach cell for the phone card. */
export function reachText(vuln: EnrichedVuln): string | null {
  const exploit = isKev(vuln) ? "CISA KEV"
    : typeof vuln.epss_score === "number" ? `EPSS ${formatProbabilityPercent(vuln.epss_score)}` : exploitText(vuln);
  const reach = vuln.graph_reachable === true ? "Reachable" : vuln.graph_reachable === false ? "Unreachable"
    : vuln.graph_reachability_not_assessed_reason ? NOT_ASSESSED[vuln.graph_reachability_not_assessed_reason].label : null;
  const text = [reach, exploit].filter(Boolean).join(" · ");
  return text || null;
}
