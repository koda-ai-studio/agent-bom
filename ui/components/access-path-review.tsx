import Link from "next/link";
import { Activity, FileSearch, ListChecks } from "lucide-react";
import { reviewStep } from "@/lib/access-investigation";
import { activityRecords, evidenceLabel } from "@/lib/access-receipts";
import type { UnifiedEdge, UnifiedNode } from "@/lib/graph-schema";
import s from "./access-investigation.module.css";

const panels = { Remediation: ListChecks, "Source evidence": FileSearch, Activity };
export type PathView = keyof typeof panels;
const text = (value: unknown) => typeof value === "string" ? value : "";

function Fields({ entries }: { entries: [string, unknown][] }) {
  return <dl className={s.fields}>{entries.map(([name, value]) =>
    text(value) ? <div key={name}><dt>{name}</dt><dd>{text(value)}</dd></div> : null
  )}</dl>;
}

function ActivityRecord({ edge }: {edge: UnifiedEdge}) {
  const rows = activityRecords(edge);
  return <>
    {!rows.length && <p>No runtime record attached to this link.</p>}
    {rows.map((row,i) => <Fields key={i} entries={[
      ["Observer", text(row.source) || "Unknown"], ["Action", row.action], ["Decision", row.decision],
      ["Observed", text(row.observed_at) || text(row.timestamp) || "Time unknown"],
      ["Event ID", row.event_id], ["Trace ID", row.trace_id],
      ...(["success_count", "failure_count", "unknown_count"] as const).map((key, index): [string, unknown] =>
        [["Succeeded","Failed","Unknown"][index]!, Number.isSafeInteger(row[key]) && Number(row[key]) >= 0 ? String(row[key]) : ""]),
    ]}/>)}
    {edge.evidence?.runtime_receipts_truncated === true && <p>Partial activity · More records exist.</p>}
  </>;
}

export function AccessPathReview({path, nodes, query, view, inspect, change, defend}: {
  path: UnifiedEdge[]; nodes: Map<string, UnifiedNode>; query: URLSearchParams;
  defend?:boolean; view: PathView; inspect: number | null; change: (value: PathView) => void;
}) {
  return <div className={s.review}>
    <div className={s.line}>
      <div className={s.tabs} role="group" aria-label="Path details">
        {(Object.keys(panels) as PathView[]).map(key => {
          if (defend && key==="Remediation") return null;
          const Icon = panels[key];
          return <button key={key} aria-pressed={view===key} onClick={() => change(key)}>
            <Icon size={15} aria-hidden="true"/>{key}
          </button>;
        })}
      </div>
      <Link className={s.target} href={`/findings?${query}`}>Target findings ↗</Link>
    </div>
    <div aria-live="polite" className={s.detail}>
      {view==="Remediation" ? <p>{reviewStep(path)} Rescan the same scope and check for alternative routes.</p> : <>
        {view==="Activity" && <p>Records apply to individual links. A policy decision alone cannot confirm an action ran.</p>}
        {path.map((edge,i) => {
          const proof = edge.evidence;
          if (inspect !== null && inspect !== i) return null;
          return <section key={edge.id} className={s.receipt}>
            <strong>{i+1} · {nodes.get(edge.source)?.label} → {nodes.get(edge.target)?.label}</strong>
            {view==="Activity" ? <ActivityRecord edge={edge}/> : <>
              <Fields entries={[
                ["Source", text(proof?.source) || "Source unavailable"], ["Basis", evidenceLabel(proof?.tier)],
                ["Action", proof?.action], ["Privilege", proof?.privilege], ["Decision", proof?.decision],
                ["Last seen", edge.last_seen || "Time unknown"], ["Linked finding", proof?.finding_id],
              ]}/>
              <details><summary>Record identifiers</summary>
                <Fields entries={[["From",edge.source],["To",edge.target],["Scan",edge.source_scan_id],["Link",edge.id]]}/>
              </details>
            </>}
          </section>;
        })}
        {inspect !== null && <button onClick={() => change(view)}>Show all links</button>}
      </>}
    </div>
  </div>;
}
