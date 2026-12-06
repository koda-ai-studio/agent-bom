"use client";

import Link from "next/link";
import { ExternalLink } from "lucide-react";

import { AIAdviceSection } from "@/components/ai-advice";
import { FindingExposureSummary } from "@/components/finding-exposure-summary";
import { storyHostServers, type useFindingExploitStory } from "@/components/finding-exploit-story";
import { FindingReconfirmation } from "@/components/finding-reconfirmation";
import type { LaneFinding } from "@/components/finding-lane-table";
import { Panel } from "@/components/finding-drawer/primitives";
import { exposedByImpactLabel } from "@/lib/credential-basis";
import { findingAssetName, findingDrawerHeading } from "@/lib/finding-drawer-heading";
import { findingAssetKind } from "@/lib/finding-exposure";
import { buildFindingInvestigationHref } from "@/lib/finding-investigation-href";
import {
  findingStatusLabel,
  findingWorkloadScope,
  sbomSourceName,
  uniqueStrings,
  verifiedRepositoryLocation,
  type EnrichedVuln,
} from "@/lib/findings-view";

type Story = ReturnType<typeof useFindingExploitStory>;

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

function assetLocation(vuln: LaneFinding): string | null {
  const repository = verifiedRepositoryLocation(vuln.repository_relative_path);
  if (repository) return repository;
  const lane = vuln.lane_evidence;
  const parts = [lane?.provider, lane?.account, lane?.environment].map((part) => part?.trim()).filter(Boolean);
  return parts.length ? parts.join(" / ") : null;
}

/** The affected asset as one compact row; columns the finding does not supply are left out. */
function AffectedAssetCard({ vuln, graphScanId }: { vuln: LaneFinding; graphScanId?: string | undefined }) {
  const name = findingAssetName(vuln);
  if (!name) return null;
  const location = assetLocation(vuln);
  const status = vuln.lifecycle_status?.trim() ? findingStatusLabel(vuln.lifecycle_status) : null;
  const columns: [string, string][] = [["Name", name], ["Type", findingAssetKind(vuln)]];
  if (location) columns.push(["Location", location]);
  if (status) columns.push(["Status", status]);
  return (
    <section className="min-w-0 overflow-hidden rounded-xl border border-outline bg-surface-elevated">
      <table aria-label="Affected asset" className="w-full table-fixed text-left text-xs">
        <thead className="border-b border-outline text-[11px] uppercase tracking-wide text-ink-tertiary">
          <tr>
            {columns.map(([label]) => <th key={label} scope="col" className={`px-3 py-2 font-medium ${label === "Name" ? "w-[38%]" : ""}`}>{label}</th>)}
            <th scope="col" className="w-20 px-3 py-2 text-right font-medium"><span className="sr-only">Action</span></th>
          </tr>
        </thead>
        <tbody>
          <tr>
            {columns.map(([label, value]) => (
              <td key={label} title={value} className={`truncate px-3 py-2.5 ${label === "Name" ? "font-medium text-foreground" : "text-ink-secondary"}`}>{value}</td>
            ))}
            <td className="px-3 py-2.5 text-right">
              <Link
                href={buildFindingInvestigationHref(vuln, { scanId: graphScanId })}
                aria-label={`Open asset ${name}`}
                className="inline-flex items-center gap-1 font-medium text-accent-mint hover:underline"
              >
                Open <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </Link>
            </td>
          </tr>
        </tbody>
      </table>
    </section>
  );
}

export function OverviewTab({ vuln, graphScanId, story }: { vuln: EnrichedVuln; graphScanId?: string | undefined; story: Story }) {
  const scope = findingWorkloadScope(vuln);
  const title = findingDrawerHeading(vuln).title;
  const texts = uniqueStrings([vuln.attack_vector_summary ?? "", vuln.summary ?? "", vuln.description ?? ""].map((text) => text.trim()))
    .filter((text) => text && text !== title);
  const description = texts.length ? texts : ["No advisory summary available."];
  // Agent and server counts already lead the facts grid as Reach.
  const impact = [
    vuln.exposed_credentials.length ? exposedByImpactLabel(vuln.exposed_credentials.length) : null,
    vuln.reachable_tools.length ? plural(vuln.reachable_tools.length, "linked tool") : null,
  ].filter(Boolean);

  return (
    <div className="space-y-3">
      <FindingReconfirmation finding={vuln} />
      <AffectedAssetCard vuln={vuln} graphScanId={graphScanId} />
      <Panel title="Exposure">
        {scope.sbomSources.length > 0 && scope.agents.length === 0 && scope.servers.length === 0 ? <p className="mb-2 text-sm text-ink-secondary">SBOM evidence; workload not identified</p> : null}
        <FindingExposureSummary vuln={vuln} hostServers={storyHostServers(story.state)} />
        {impact.length ? <p className="mt-2 text-xs text-ink-secondary">{impact.join(" · ")}</p> : null}
        {scope.sbomSources.map((source) => <p key={source} className="mt-1 break-words text-xs text-ink-secondary">SBOM source: {sbomSourceName(source)}</p>)}
      </Panel>
      <Panel title="Description">
        {description.map((text) => <p key={text} className="max-w-prose text-sm leading-6 text-ink-secondary">{text}</p>)}
        <AIAdviceSection assessment={vuln.ai_assessment} />
      </Panel>
    </div>
  );
}
