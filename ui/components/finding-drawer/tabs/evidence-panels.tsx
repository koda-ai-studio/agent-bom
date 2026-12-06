"use client";

import Link from "next/link";
import { useState } from "react";
import { ExternalLink, FileSearch } from "lucide-react";

import { KeyVal, Panel, TagList } from "@/components/finding-drawer/primitives";
import { severitySourceLabel } from "@/lib/api";
import { advisoryMatchNeedsReview, cvssVersion, formatFindingTimestamp, uniqueStrings, type EnrichedVuln, type OfficialAdvisoryLink } from "@/lib/findings-view";
import { exposurePriorityLabel } from "@/lib/plain-labels";
import { formatProbabilityPercent } from "@/lib/probability-format";

export function formatDateOnly(value: string): string {
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return value;
  return new Date(parsed).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function formatProvenance(value: EnrichedVuln["provenance"]): string {
  if (typeof value === "string" && value.trim()) return value.trim();
  if (!value || typeof value !== "object") return "Unavailable";
  const parts: string[] = [];
  for (const key of ["source", "collector", "basis", "method"] as const) {
    const field = value[key];
    if (typeof field === "string" && field.trim()) parts.push(field.trim());
  }
  return uniqueStrings(parts).join(" · ") || "Available in raw evidence";
}

export function IntelligencePanel({ vuln }: { vuln: EnrichedVuln }) {
  const version = cvssVersion(vuln.cvss_vector);
  const published = vuln.published_at ?? vuln.published ?? vuln.nvd_published;
  return (
    <Panel title="Security intelligence">
      <div className="space-y-2 break-words text-xs text-ink-secondary">
        {typeof vuln.cvss_score === "number" ? <div><KeyVal label="CVSS" value={vuln.cvss_score.toFixed(1)} /><span>{[version ? `v${version}` : null, vuln.cvss_severity].filter(Boolean).join(" · ")}</span></div> : null}
        {typeof vuln.epss_score === "number" ? <KeyVal label="EPSS" value={formatProbabilityPercent(vuln.epss_score)} /> : null}
        {typeof vuln.epss_percentile === "number" ? <KeyVal label="EPSS percentile" value={vuln.epss_percentile.toFixed(1)} /> : null}
        {typeof vuln.is_kev === "boolean" ? <KeyVal label="CISA KEV" value={vuln.is_kev ? "Known exploited" : "Not listed"} /> : null}
        {vuln.kev_date_added ? <KeyVal label="KEV added" value={formatDateOnly(vuln.kev_date_added)} /> : null}
        {vuln.cvss_vector ? <KeyVal label="CVSS vector" value={vuln.cvss_vector} /> : null}
        {vuln.severity_source ? <KeyVal label="Severity source" value={severitySourceLabel(vuln.severity_source) ?? vuln.severity_source} /> : null}
        {vuln.severity_note ? <p>{vuln.severity_note}</p> : null}
        {published ? <KeyVal label="Published" value={formatDateOnly(published)} /> : null}
        {vuln.modified_at ? <KeyVal label="Modified" value={formatDateOnly(vuln.modified_at)} /> : null}
      </div>
    </Panel>
  );
}

const TONE = {
  danger: "border-[color:var(--severity-critical-border)] bg-[color:var(--severity-critical-bg)] text-[color:var(--severity-critical)]",
  warning: "border-[color:var(--severity-medium-border)] bg-[color:var(--severity-medium-bg)] text-[color:var(--severity-medium)]",
  info: "border-[color:var(--severity-low-border)] bg-[color:var(--severity-low-bg)] text-[color:var(--severity-low)]",
  neutral: "border-outline bg-surface text-ink-secondary",
} as const;

export function ReachBadges({ vuln }: { vuln: EnrichedVuln }) {
  const reviewOnly = advisoryMatchNeedsReview(vuln);
  const runtime = vuln.runtime_evidence?.state;
  if (!reviewOnly && !vuln.effective_reach_band && !runtime) return null;
  const activity = runtime && runtime !== "static";
  return (
    <div className="flex flex-wrap items-center gap-2">
      {reviewOnly ? <p className="text-sm text-ink-secondary">Reachability unknown</p> : vuln.effective_reach_band ? (
        <span
          data-testid="finding-exposure-priority"
          title="Finding-level priority from severity, exploit signals and exposure. Attack-path reachability is the hop-receipt verdict shown on each path."
          className={`rounded border px-2 py-0.5 text-xs font-medium ${TONE.warning}`}
        >
          {exposurePriorityLabel(vuln.effective_reach_band, vuln.effective_reach_score)}
        </span>
      ) : null}
      {activity ? (
        <span className={`rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${runtime === "blocked" ? TONE.danger : TONE.info}`}>
          Related runtime activity: {runtime}
        </span>
      ) : null}
      {activity ? (
        <p className="basis-full text-xs text-ink-tertiary">
          Matched agent or tool activity; this does not prove execution of the vulnerable code or exploitation.
        </p>
      ) : null}
      {runtime === "blocked" ? <Link href="/traces" className="text-xs text-accent-mint hover:underline">Open trace explorer</Link> : null}
    </div>
  );
}

const RUNTIME_LABEL: Record<string, string> = {
  runtime_ioc_observed: "IOC observed",
  runtime_alert_observed: "Alert observed",
  runtime_activity_observed: "Activity observed",
  no_runtime_signal: "No runtime signal",
};
const RUNTIME_TONE: Record<string, string> = {
  runtime_ioc_observed: TONE.danger,
  runtime_alert_observed: TONE.warning,
  runtime_activity_observed: TONE.info,
};

export function WorkloadRuntimeEvidencePanel({ evidence }: { evidence: EnrichedVuln["workload_runtime_evidence"] }) {
  if (!evidence?.state) return null;
  const state = evidence.state;
  const sourceKinds = Array.isArray(evidence.source_kinds) ? evidence.source_kinds.filter(Boolean) : [];
  return (
    <Panel title="Workload runtime evidence">
      <div className="space-y-3 text-sm text-ink-secondary">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${RUNTIME_TONE[state] ?? TONE.neutral}`}>
            {RUNTIME_LABEL[state] ?? state.replaceAll("_", " ")}
          </span>
          {typeof evidence.signal_count === "number" ? (
            <span className="text-xs text-ink-tertiary">{evidence.signal_count} signal{evidence.signal_count === 1 ? "" : "s"}</span>
          ) : null}
        </div>
        {evidence.latest_observed_at ? <KeyVal label="Latest observed" value={formatFindingTimestamp(evidence.latest_observed_at)} /> : null}
        {sourceKinds.length > 0 ? <TagList label="Sources" values={sourceKinds} /> : null}
        <p className="text-xs leading-5 text-ink-tertiary">
          Additive CWPP/EDR metadata only — absence of a signal is not a clean-workload assertion
          {evidence.clean_workload_assertion === false ? " (clean_workload_assertion: false)" : ""}.
          Distinct from proxy/gateway runtime evidence on the Overview reach badges.
        </p>
      </div>
    </Panel>
  );
}

const ADVISORY_LIMIT = 4;

export function AdvisoryLinks({ references }: { references: OfficialAdvisoryLink[] }) {
  const [expanded, setExpanded] = useState(false);
  if (references.length === 0) return null;
  const shown = expanded ? references : references.slice(0, ADVISORY_LIMIT);
  return (
    <div className="space-y-2">
      <div className="text-[11px] font-medium uppercase tracking-wide text-ink-tertiary">Advisories</div>
      <div className="flex flex-col gap-1.5">
        {shown.map((ref) => (
          <a
            key={ref.href}
            href={ref.href}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-w-0 items-center gap-2 rounded-lg border border-outline bg-surface px-3 py-1.5 text-xs text-ink-secondary transition-colors hover:border-outline-strong hover:text-foreground"
          >
            <FileSearch className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" aria-hidden="true" />
            <span className="shrink-0 font-medium text-foreground">{ref.label}</span>
            <span className="truncate text-ink-tertiary">{ref.href}</span>
            <ExternalLink className="ml-auto h-3 w-3 shrink-0" aria-hidden="true" />
          </a>
        ))}
      </div>
      {references.length > ADVISORY_LIMIT ? (
        <button type="button" onClick={() => setExpanded((value) => !value)} className="text-[11px] font-medium text-accent-mint hover:underline">
          {expanded ? "Show fewer" : `Show all ${references.length} advisories`}
        </button>
      ) : null}
    </div>
  );
}
