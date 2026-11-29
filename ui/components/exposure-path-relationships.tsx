import { ShieldAlert } from "lucide-react";
import type { ExposurePath } from "@/lib/exposure-path";
import { humanizeRelationship } from "@/lib/exposure-path-graph-layout";

/** Relationship proof, assessment basis and the evidence drawer for one selected path. */
export function ExposurePathRelationships({ path, title, primaryActionDetail, detailsSlot }: {
  path: ExposurePath;
  title?: string | undefined;
  primaryActionDetail?: string | undefined;
  detailsSlot?: React.ReactNode | undefined;
}) {
  const evidence = path.evidence;
  const pathSummary = path.summary || "Review the ordered relationships and their source evidence for this path.";
  return (
    <div className="ep-details-body">
      <section aria-label="Assessment scope">
        <p className="text-sm text-[color:var(--text-secondary)]">Recorded relationships do not establish effective permission, exploitation or successful data access.</p>
        {path.provenance?.scanId && <p className="break-all text-sm text-[color:var(--text-tertiary)]">Snapshot: {path.provenance.scanId}</p>}
      </section>
      <div className="text-sm text-ink-secondary"><p className="font-medium">Source summary · consult assessments and receipts</p><blockquote className="mt-1">{pathSummary}</blockquote></div>
      {title && <details className="text-sm text-ink-secondary"><summary className="cursor-pointer">Source-provided title</summary>
        <p className="mt-2">This label is not an assessment of reachability, exploitation, or impact.</p><blockquote className="mt-1">{title}</blockquote>
      </details>}
      {primaryActionDetail && <p className="ep-summary">{primaryActionDetail}</p>}
      <section aria-label="Relationship proof">
        <div className="ep-kicker mb-2">
          Relationship proof
        </div>
        <div className="ep-proof-list">
          {path.relationships.map((relationship) => (
            <div key={relationship.id} className="ep-proof-row">
              <div className="min-w-0">
                <span className="ep-proof-source">{humanizeRelationship(relationship.relationship)}</span>
                <span className="ep-proof-target">
                  {path.hops.find((hop) => hop.id === relationship.source)?.label ?? relationship.source}
                  {relationship.direction === "bidirectional" ? " ↔ " : relationship.direction === "directed" ? " → " : " · "}
                  {path.hops.find((hop) => hop.id === relationship.target)?.label ?? relationship.target}
                </span>
                <span className="mt-1 block text-sm text-[color:var(--text-secondary)]">
                  {relationship.direction === "directed" ? "Directed" : relationship.direction === "bidirectional" ? "Bidirectional" : "Direction unrecorded"}
                  {" · "}{relationship.traversable === true ? "Traversal permitted" : relationship.traversable === false ? "Context only; not traversable" : "Traversal unrecorded"}
                </span>
              </div>
            </div>
          ))}
          {path.relationships.length === 0 && (
            <div className="ep-empty-proof">No relationship evidence attached.</div>
          )}
        </div>
      </section>

      {path.evidenceDimensions && <section aria-label="Assessment basis" className="space-y-2 text-sm text-[color:var(--text-secondary)]">
        {Object.entries(path.evidenceDimensions).map(([dimension, assessment]) => <div key={dimension}>
          <span className="font-medium capitalize">{dimension}: </span>
          {[...(assessment.basis ?? []), ...(assessment.reasonCodes ?? [])].map((reason) => reason.replaceAll("_", " ")).join(" · ") || assessment.status}
        </div>)}
      </section>}

      <aside aria-label="Evidence drawer" className="ep-role-row">
        <div className="ep-kicker ep-kicker-wide">
          Evidence drawer
        </div>
        <EvidenceRow label="Findings" values={path.findings} />
        <EvidenceRow label="Agents" values={path.affectedAgents} />
        <EvidenceRow label="Servers" values={path.affectedServers} />
        <section aria-label="Reported exposure context" className="col-span-full grid gap-2 sm:grid-cols-2">
          <EvidenceRow label="Tools" values={path.reachableTools} emptyLabel="none" />
          <EvidenceRow label="Credential references" values={path.exposedCredentials} emptyLabel="none" />
          {(path.reachableTools.length > 0 || path.exposedCredentials.length > 0) && <p className="col-span-full text-xs text-ink-secondary">
            Reported exposure context. These entries do not add path hops or establish access.
          </p>}
        </section>
        <div className="ep-evidence-score">
          <div className="ep-evidence-meta">
            <ShieldAlert className="h-3.5 w-3.5 text-[color:var(--status-danger)]" />
            <span>CVSS {evidence?.cvssScore ?? "n/a"}</span>
            <span>EPSS {typeof evidence?.epssScore === "number" ? evidence.epssScore.toFixed(3) : "n/a"}</span>
            {evidence?.isKev && <span className="font-semibold text-[color:var(--status-danger)]">KEV</span>}
          </div>
        </div>
      </aside>
      {detailsSlot ? <div>{detailsSlot}</div> : null}
    </div>
  );
}

function EvidenceRow({ label, values, emptyLabel = "none" }: { label: string; values: string[]; emptyLabel?: string }) {
  return (
    <div className="ep-evidence-row">
      <div className="ep-evidence-label">{label}</div>
      <div className="ep-evidence-values">
        {(values.length > 0 ? values : [emptyLabel]).slice(0, 3).map((value, index) => (
          <span key={`${label}-${index}-${value}`} className="ep-evidence-chip">{value}</span>
        ))}
        {values.length > 3 && <span className="ep-evidence-more">+{values.length - 3}</span>}
      </div>
    </div>
  );
}
