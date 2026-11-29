"use client";

import { countLabel } from "@/lib/count-label";
import Link from "next/link";
import { useState } from "react";
import type { ExposurePath } from "@/lib/exposure-path";
import type { GraphHopEvidence } from "@/lib/graph-schema";
import { GraphHopEvidenceInspector } from "@/components/graph-hop-evidence-inspector";

type PathProps = { path: ExposurePath };

/** Receipts that belong to the hop they are indexed against; a misplaced receipt never counts. */
function matchingReceipts(path: ExposurePath): GraphHopEvidence[] {
  return path.hops.slice(1).flatMap((target, index) => {
    const receipt = path.hopEvidence?.[index];
    if (!receipt) return [];
    return receipt.source_node_id === path.hops[index]?.id && receipt.target_node_id === target.id ? [receipt] : [];
  });
}

function isBlocked(receipt: GraphHopEvidence): boolean {
  return receipt.runtime_observed_state === "blocked" || receipt.runtime_outcome === "blocked"
    || Boolean(receipt.authority?.decisions?.some(decision => decision.decision === "explicit_deny" || decision.decision === "implicit_deny"));
}

function PathHopEvidence({ path }: PathProps) {
  return <GraphHopEvidenceInspector hops={path.hops} receipts={path.hopEvidence} />;
}

/** Reach & connections: receipt counts, the bounded neighbour explorer and the hop inspector. */
export function PathReachPanel({ path, onConnections }: PathProps & { onConnections: () => void }) {
  const receipts = matchingReceipts(path);
  const blocked = receipts.filter(isBlocked);
  return <>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <p className="text-xs text-ink-secondary">
        {countLabel(Math.max(0, path.hops.length - 1), "path hop")} · {countLabel(receipts.length, "matching receipt")} · {countLabel(blocked.length, "hop")} with recorded denial or blocking.
        {" "}Inspect each hop for identity, action, resource, direction, freshness and permission evidence. Graph connectivity alone does not establish effective access.
      </p>
      <button type="button" onClick={onConnections} className="rounded-md border border-outline px-2.5 py-1 text-xs font-medium hover:bg-surface-muted">Explore incoming and outgoing connections</button>
    </div>
    <PathHopEvidence path={path} />
  </>;
}

/** Assume compromise: a scenario assumption only, never an observation. */
export function PathCompromisePanel({ path }: PathProps) {
  const [assumed, setAssumed] = useState(false);
  const scenarioStart = path.hops.findIndex(hop => hop.entityType === "agent");
  const scenarioHops = scenarioStart >= 0 ? path.hops.slice(scenarioStart) : [];
  const scenarioBlocked = matchingReceipts(path).filter(isBlocked).filter(receipt => scenarioHops.some(hop => hop.id === receipt.source_node_id));
  if (scenarioStart < 0) return <p>No canonical agent is recorded on this path. Collect agent identity before assigning a compromise scenario.</p>;
  return <>
    <label className="flex min-h-11 items-center gap-2"><input type="checkbox" checked={assumed} onChange={event => setAssumed(event.target.checked)} />Assume an attacker controls {path.hops[scenarioStart]?.label}</label>
    {assumed ? <>
      <p><strong>Scenario assumption only.</strong> Inspect the recorded path for candidate actions and stopping conditions. This does not establish a successful compromise.</p>
      <p>{scenarioBlocked.length ? `${countLabel(scenarioBlocked.length, "hop")} ${scenarioBlocked.length === 1 ? "contains" : "contain"} denial or blocking evidence. Do not assume downstream access through those hops.` : "No denial or blocking receipt is attached to this path; this is not proof that controls are absent."}</p>
      <p>Every subsequent action still needs applicable permission and vulnerability prerequisites. Missing receipts remain unknown.</p>
      <GraphHopEvidenceInspector hops={scenarioHops} receipts={path.hopEvidence?.slice(scenarioStart)} />
    </> : <p>Select the assumption to examine this path as a conditional misuse scenario. No calls are executed or controls changed.</p>}
  </>;
}

/** CVE conditions: advisory prerequisites, kept apart from local exploitability. */
export function PathConditionsPanel({ path }: PathProps) {
  const conditions = [
    ["Attack vector", path.evidence?.attackVector],
    ["Attack complexity", path.evidence?.attackComplexity],
    ["Privileges required", path.evidence?.privilegesRequired],
    ["User interaction", path.evidence?.userInteraction],
  ];
  return <>
    <p><strong>Local exploitability: {path.evidenceDimensions?.exploitability.verdict?.replaceAll("_", " ") ?? "not assessed"}.</strong> Advisory conditions describe the vulnerability, not whether this deployment satisfies them.</p>
    <dl className="grid gap-3 sm:grid-cols-2">{conditions.map(([label, value]) => <div key={label}><dt className="text-ink-secondary">{label}</dt><dd>{value || "Not recorded"}</dd></div>)}</dl>
    {path.evidence?.cvssVector && <p className="break-all font-mono text-xs">{path.evidence.cvssVector}</p>}
    <details><summary className="cursor-pointer py-2 font-medium">Evidence to collect next</summary><p>Verify the deployed package version, vulnerable feature/configuration, reachable entry point, required privileges and effective mitigations. CVSS, EPSS and KEV alone cannot establish local exploitability.</p></details>
  </>;
}

const RESOURCE_TYPES = ["environment", "cluster", "data_store", "dataset", "resource", "cloud_resource"];

/** Potential impact: the recorded category and the resources on the path, not an observed outcome. */
export function PathImpactPanel({ path }: PathProps) {
  const resources = path.hops.filter(hop => RESOURCE_TYPES.includes(hop.entityType ?? ""));
  return <>
    <p>Recorded impact category: <strong>{path.evidenceDimensions?.impact.category ?? path.evidence?.impactCategory ?? "not recorded"}</strong>. This category is not an observed outcome.</p>
    {resources.length ? <><p>Resources on this path, subject to each hop's permissions and prerequisites:</p><ul className="list-disc pl-5">{resources.map(resource => <li key={resource.id}>{resource.label}</li>)}</ul></>
      : <p>No downstream data asset or environment is identified by the available node types on this path. Collect resource and authorization relationships before assigning a blast radius.</p>}
    <p>Next evidence: inspect the permitted action on each target and collect audit outcomes to distinguish attempted access, denial, failure and actual effects.</p>
  </>;
}

/** Recorded activity: runtime receipts and an agent-scoped trace link by recorded identity. */
export function PathActivityPanel({ path, scanId }: PathProps & { scanId?: string | undefined }) {
  const receipts = matchingReceipts(path);
  const blocked = receipts.filter(isBlocked);
  const observed = receipts.filter(receipt => receipt.runtime_observed_state === "observed" || receipt.runtime_observed_state === "blocked");
  const agents = [...new Set(path.hops.filter(hop => hop.entityType === "agent").flatMap(hop => hop.rawLabel ? [hop.rawLabel] : []))];
  return <>
    <p>{countLabel(observed.length, "matching hop receipt")} {observed.length === 1 ? "records" : "record"} runtime activity; {countLabel(blocked.length, "hop")} {blocked.length === 1 ? "records" : "record"} blocking or denial. An observed call does not establish vulnerable-code execution or successful access.</p>
    {!observed.length && <p>No runtime observation is attached to this path. Collect gateway or service audit events with stable agent, tool, target and event identities.</p>}
    {!agents.length && <p>A recorded agent name is unavailable; an activity filter cannot be established from display labels.</p>}
    {!!agents.length && <p>Activity is filtered by the recorded agent name. Shared names may include other agents; use exact event references to correlate a hop.</p>}
    {agents.map(agent => {
      const params = new URLSearchParams({ agent });
      if (scanId) params.set("scan", scanId);
      return <Link key={agent} href={`/traces?${params}`} className="mr-3 inline-block min-h-11 py-3 underline">Recorded activity for {agent}</Link>;
    })}
    <PathHopEvidence path={path} />
  </>;
}
