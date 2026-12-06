"use client";

import { ChevronDown, ChevronRight, ExternalLink } from "lucide-react";

import { AIAdviceBadge } from "@/components/ai-advice";
import { openOccurrenceLabel, resolutionReasonLabel } from "@/components/finding-lifecycle";
import { ReconfirmationBadge } from "@/components/finding-reconfirmation";
import { severityDot } from "@/lib/api";
import { findingRowTitle } from "@/lib/finding-row-display";
import type { EnrichedVuln } from "@/lib/findings-view";
import { getOsvVulnerabilityUrl } from "@/lib/vulnerabilities";

/** Plain-language title, then the advisory id in mono with its OSV link and the evidence badge. */
export function FindingIdentityBlock({ vuln, onOpen, occurrencesExpanded, onToggleOccurrences }: {
  vuln: EnrichedVuln;
  onOpen: () => void;
  occurrencesExpanded: boolean;
  onToggleOccurrences: () => void;
}) {
  const { title, advisoryId } = findingRowTitle(vuln);
  const osv = getOsvVulnerabilityUrl(vuln.id);
  return (
    <div className="flex min-w-0 items-start gap-1">
      <button
        type="button"
        onClick={(event) => { event.stopPropagation(); onOpen(); }}
        aria-label={`Open details for ${vuln.id}`}
        className="mt-0.5 shrink-0 rounded p-0.5 text-ink-tertiary transition-colors hover:bg-surface-elevated hover:text-ink-secondary"
      >
        <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      <div className="min-w-0 flex-1">
        <div className="flex min-w-0 items-center gap-2">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${severityDot(vuln.severity)}`} aria-hidden="true" />
          <button
            type="button"
            data-testid="finding-open"
            onClick={(event) => { event.stopPropagation(); onOpen(); }}
            title={title}
            className="min-w-0 truncate text-left text-[13px] font-medium text-foreground transition-colors hover:underline hover:decoration-[color:var(--border-strong)] hover:underline-offset-2"
          >
            {title}
          </button>
          <AIAdviceBadge assessment={vuln.ai_assessment} />
        </div>
        <div className="mt-0.5 flex min-w-0 flex-nowrap items-center gap-x-2 pl-3.5">
          {advisoryId ? <span className="min-w-0 truncate font-mono text-[11px] text-ink-tertiary" title={advisoryId}>{advisoryId}</span> : null}
          {osv ? (
            <a
              href={osv}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(event) => event.stopPropagation()}
              className="inline-flex shrink-0 items-center gap-0.5 text-[11px] text-ink-tertiary underline decoration-dotted underline-offset-2 transition-colors hover:text-foreground"
            >
              OSV
              <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
            </a>
          ) : null}
          <OccurrenceBadge vuln={vuln} expanded={occurrencesExpanded} onToggle={onToggleOccurrences} />
        </div>
        <div className="pl-3.5"><ReconfirmationBadge finding={vuln} /></div>
      </div>
    </div>
  );
}

/** "3 assets" evidence badge; expands the per-asset occurrence list. */
export function OccurrenceBadge({ vuln, expanded, onToggle }: { vuln: EnrichedVuln; expanded: boolean; onToggle: () => void }) {
  const count = vuln.occurrence_count ?? 1;
  if (count <= 1) return null;
  const noun = `${count.toLocaleString()} assets`;
  const state = openOccurrenceLabel(vuln.open_occurrence_count, vuln.resolved_occurrence_count);
  return (
    <button
      type="button"
      aria-label={`${expanded ? "Hide" : "Show"} ${noun}`}
      aria-expanded={expanded}
      title={state ?? undefined}
      onClick={(event) => { event.stopPropagation(); onToggle(); }}
      className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-outline bg-surface px-1.5 text-[11px] font-medium leading-4 text-ink-secondary transition hover:border-outline-strong hover:text-foreground"
    >
      {expanded ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : <ChevronRight className="h-3 w-3" aria-hidden="true" />}
      {noun}
    </button>
  );
}

export function OccurrenceList({ vuln }: { vuln: EnrichedVuln }) {
  const visible = (vuln.occurrences ?? []).slice(0, 8);
  const remaining = Math.max(0, (vuln.occurrence_count ?? visible.length) - visible.length);
  const state = openOccurrenceLabel(vuln.open_occurrence_count, vuln.resolved_occurrence_count);
  return (
    <div className="rounded-lg border border-outline bg-background p-3">
      <p className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-ink-tertiary">
        Findings by asset{state ? <span className="ml-2 font-normal normal-case tracking-normal">{state}</span> : null}
      </p>
      <ul className="grid gap-2 text-[11px] text-ink-secondary sm:grid-cols-2 xl:grid-cols-4">
        {visible.map((occurrence, index) => {
          const asset = occurrence.asset;
          const key = occurrence.finding_id ?? occurrence.occurrence_id ?? asset?.stable_id ?? String(index);
          const detail = [occurrence.status, occurrence.stale ? "stale" : null, occurrence.resolution_reason ? resolutionReasonLabel(occurrence.resolution_reason) : null, asset?.asset_type, occurrence.package_version, occurrence.owner]
            .filter((value): value is string => Boolean(value))
            .join(" · ");
          return (
            <li key={key} className="min-w-0 rounded border border-outline bg-surface px-2.5 py-2">
              <ReconfirmationBadge finding={occurrence} />
              <span className="block truncate font-mono text-foreground" title={asset?.name || asset?.stable_id || "No asset name recorded"}>
                {asset?.name || asset?.stable_id || "—"}
              </span>
              {detail ? <span className="mt-0.5 block truncate text-ink-tertiary">{detail}</span> : null}
            </li>
          );
        })}
      </ul>
      {remaining > 0 || vuln.occurrences_truncated ? (
        <p className="mt-2 text-[11px] text-ink-tertiary">
          {remaining > 0 ? `${remaining} more findings retained.` : "Additional findings are retained."} Narrow the query to inspect a specific asset.
        </p>
      ) : null}
    </div>
  );
}
