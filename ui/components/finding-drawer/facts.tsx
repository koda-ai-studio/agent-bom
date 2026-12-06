import type { LaneEvidence } from "@/components/finding-lane-table";
import { severityText } from "@/lib/api";
import { groupFindingControls } from "@/lib/finding-controls";
import { findingAssetName } from "@/lib/finding-drawer-heading";
import {
  findingStatusLabel,
  findingWorkloadScope,
  formatFindingTimestamp,
  uniqueStrings,
  type EnrichedVuln,
} from "@/lib/findings-view";
import { formatProbabilityPercent } from "@/lib/probability-format";

export interface FindingFact {
  label: string;
  value: string;
  /** Full value when the shown one is shortened. */
  title?: string | undefined;
}

type FactsInput = EnrichedVuln & { lane_evidence?: LaneEvidence | undefined };

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

function shortList(values: string[], limit: number): FindingFact["value"] {
  return values.length > limit ? `${values.slice(0, limit).join(" · ")} +${values.length - limit}` : values.join(" · ");
}

function formatDay(value: string): string {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? value : new Date(parsed).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** Summary facts from fields the finding already carries; a field the finding lacks is left out. */
export function findingDrawerFacts(vuln: FactsInput): FindingFact[] {
  const facts: (FindingFact | null)[] = [];
  const rule = vuln.lane_evidence?.rule?.trim();
  const id = vuln.id?.trim();
  if (rule) facts.push({ label: "Rule", value: rule });
  else if (id && !/\s/.test(id)) facts.push({ label: "ID", value: id });

  const sources = uniqueStrings([vuln.detection_source ?? "", ...vuln.sources, ...vuln.advisory_sources])
    .filter((source) => source && source !== "finding" && source !== vuln.finding_type);
  if (sources.length) facts.push({ label: "Source", value: shortList(sources, 3), title: sources.join(", ") });

  const severity = [
    severityText(vuln.severity, vuln),
    typeof vuln.cvss_score === "number" ? `CVSS ${vuln.cvss_score.toFixed(1)}` : null,
    typeof vuln.epss_score === "number" ? `EPSS ${formatProbabilityPercent(vuln.epss_score)}` : null,
  ].filter(Boolean).join(" · ");
  facts.push({ label: "Severity", value: severity });

  if (vuln.lifecycle_status?.trim()) facts.push({ label: "Status", value: `${findingStatusLabel(vuln.lifecycle_status)}${vuln.stale ? " · stale" : ""}` });
  if (vuln.first_seen) facts.push({ label: "First seen", value: formatFindingTimestamp(vuln.first_seen) });
  const lastSeen = vuln.last_observed ?? vuln.last_seen;
  if (lastSeen) facts.push({ label: "Last seen", value: formatFindingTimestamp(lastSeen) });

  const asset = findingAssetName(vuln);
  if (asset) facts.push({ label: "Affected asset", value: asset });

  const scope = findingWorkloadScope(vuln);
  const reach = [scope.agents.length ? plural(scope.agents.length, "agent") : null, scope.servers.length ? plural(scope.servers.length, "MCP server") : null].filter(Boolean);
  if (reach.length) facts.push({ label: "Reach", value: reach.join(" · ") });

  // A control with no known framework is named by its own code rather than a generic bucket.
  const frameworks = groupFindingControls(vuln.framework_tags, vuln.controls)
    .flatMap((group) => (group.framework === "other" ? group.controls.map((control) => control.code) : [group.label]));
  if (frameworks.length) facts.push({ label: "Frameworks", value: shortList(frameworks, 2), title: frameworks.join(", ") });

  if (typeof vuln.is_kev === "boolean") {
    facts.push({ label: "KEV", value: vuln.is_kev ? `Known exploited${vuln.kev_date_added ? ` · added ${formatDay(vuln.kev_date_added)}` : ""}` : "Not listed" });
  }
  return facts.filter((fact): fact is FindingFact => fact !== null && Boolean(fact.value));
}

export function FindingFactsGrid({ vuln }: { vuln: FactsInput }) {
  const facts = findingDrawerFacts(vuln);
  return (
    <ul aria-label="Finding facts" className="grid grid-cols-2 gap-x-5 gap-y-2.5 sm:grid-cols-3">
      {facts.map((fact) => (
        <li key={fact.label} className="min-w-0">
          <div role="term" className="text-[11px] font-medium uppercase tracking-wide text-ink-tertiary">{fact.label}</div>
          <div role="definition" title={fact.title ?? fact.value} className="mt-0.5 truncate text-[13px] text-foreground">{fact.value}</div>
        </li>
      ))}
    </ul>
  );
}
