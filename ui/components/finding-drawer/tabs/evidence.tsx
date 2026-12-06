"use client";

import Link from "next/link";

import { EvalCoverageEvidencePanel } from "@/components/eval-coverage-panel";
import { FindingAffectedAsset } from "@/components/finding-affected-asset";
import { FindingControlGroups } from "@/components/finding-control-groups";
import { FindingExploitStory, type useFindingExploitStory } from "@/components/finding-exploit-story";
import { FindingReconfirmation } from "@/components/finding-reconfirmation";
import { KeyVal, Panel, TagList } from "@/components/finding-drawer/primitives";
import {
  AdvisoryLinks,
  IntelligencePanel,
  ReachBadges,
  WorkloadRuntimeEvidencePanel,
  formatProvenance,
} from "@/components/finding-drawer/tabs/evidence-panels";
import { EXPOSED_BY_IMPACT } from "@/lib/credential-basis";
import { groupFindingControls } from "@/lib/finding-controls";
import { buildWhyItMatters } from "@/lib/finding-why-matters";
import {
  findingWorkloadScope,
  officialAdvisoryLinks,
  uniqueStrings,
  verifiedRepositoryLocation,
  type EnrichedVuln,
} from "@/lib/findings-view";

type Story = ReturnType<typeof useFindingExploitStory>;

function ImpactSection({ vuln, graphScanId, story }: { vuln: EnrichedVuln; graphScanId?: string | undefined; story: Story }) {
  return (
    <section className="space-y-2">
      <h3 className="text-sm font-semibold text-foreground">Impact and attack conditions</h3>
      <p className="max-w-prose text-xs leading-5 text-ink-secondary">Review advisory prerequisites and recorded connections. Local exploitability and observed losses require separate evidence.</p>
      <FindingExploitStory vuln={vuln} graphScanId={graphScanId} story={story} />
      {story.state.status === "absent" ? <p className="text-xs text-ink-secondary">No impact story is recorded for this finding. Collect the affected component’s relationships to build one.</p> : null}
    </section>
  );
}

/** Evidence and impact, as section cards in two columns when the drawer is wide enough. */
export function EvidenceTab({ vuln, graphScanId, story }: { vuln: EnrichedVuln; graphScanId?: string | undefined; story: Story }) {
  const scope = findingWorkloadScope(vuln);
  const references = officialAdvisoryLinks(vuln.references);
  const whyItMatters = buildWhyItMatters(vuln, { scanId: graphScanId });
  const cweIds = uniqueStrings(vuln.cwe_ids ?? []);
  const investigationSources = uniqueStrings([...vuln.sources, ...vuln.advisory_sources]);
  const controlGroups = groupFindingControls(vuln.framework_tags, vuln.controls);

  return (
    <div className="@container space-y-3">
      <FindingReconfirmation finding={vuln} />
      <ImpactSection vuln={vuln} graphScanId={graphScanId} story={story} />
      <ReachBadges vuln={vuln} />
      <div className="grid items-start gap-3 @2xl:grid-cols-2">
        <Panel title="Affected asset" accent>
          <FindingAffectedAsset vuln={vuln} />
        </Panel>
        <IntelligencePanel vuln={vuln} />
        {vuln.eval_coverage ? <Panel title="Safety eval coverage"><EvalCoverageEvidencePanel evidence={vuln.eval_coverage} /></Panel> : null}
        <Panel title="Affected scope">
          <div className="space-y-3">
            <TagList label="Packages" values={vuln.packages} />
            <TagList label="Agents" values={scope.agents} />
            <TagList label="MCP servers" values={scope.servers} />
            <TagList label="SBOM sources" values={scope.sbomSources} />
            <TagList label={EXPOSED_BY_IMPACT} values={vuln.exposed_credentials} />
            <TagList label="Linked tools" values={vuln.reachable_tools} />
          </div>
          {whyItMatters ? <div className="mt-3 space-y-2 text-xs leading-5 text-ink-secondary">
            {whyItMatters.paragraphs.map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
            {whyItMatters.links.map((link) => <Link key={link.href} href={link.href} className="mr-3 inline-block text-accent-mint hover:underline">{link.label}</Link>)}
          </div> : null}
        </Panel>
        {vuln.finding_class === "misconfiguration" || vuln.repository_relative_path !== undefined ? <Panel title="Repository location">
          <p className="break-words text-sm text-ink-secondary">{verifiedRepositoryLocation(vuln.repository_relative_path) ?? "Unknown — no verified repository-relative location supplied"}</p>
        </Panel> : null}
        <Panel title="Investigation sources">
          <div className="space-y-3">
            <TagList label="Signals" values={investigationSources} />
            <TagList label="Aliases" values={vuln.aliases ?? []} mono />
            <TagList label="Weaknesses" values={cweIds} mono />
            <AdvisoryLinks references={references} />
          </div>
        </Panel>
        <Panel title="Provenance">
          <div className="grid gap-x-5 gap-y-1.5 text-xs text-ink-secondary">
            <KeyVal label="Finding sources" value={investigationSources.join(", ") || "Unavailable"} />
            <KeyVal label="Scan" value={vuln.scan_id ?? "Unavailable"} />
            <KeyVal label="Evidence provenance" value={formatProvenance(vuln.provenance)} />
            <KeyVal label="Match confidence" value={vuln.match_confidence_tier ?? "Unavailable"} />
            <KeyVal label="Data confidence" value={typeof vuln.confidence === "number" ? `${(vuln.confidence * 100).toFixed(0)}%` : "Unavailable"} />
          </div>
        </Panel>
        {controlGroups.length > 0 ? (
          <Panel title="Compliance controls">
            <FindingControlGroups groups={controlGroups} />
          </Panel>
        ) : null}
        <WorkloadRuntimeEvidencePanel evidence={vuln.workload_runtime_evidence} />
      </div>
    </div>
  );
}
