import Link from "next/link";
import { isStaticDemo, STATIC_DEMO_QUICKSTART_URL } from "@/lib/static-demo";
import { AccessBindings } from "./access-bindings";
import { activityRecords, evidenceLabel } from "@/lib/access-receipts";
import type { UnifiedEdge, UnifiedNode } from "@/lib/graph-schema";
import s from "./access-investigation.module.css";

const panels = ["Roles", "Source evidence", "Activity", "Remediation"] as const;
export type PathView = typeof panels[number];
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

export function AccessPathReview({ref, path, nodes, query, view, inspect, change, reset, children}: {
  ref?: React.Ref<HTMLElement>; path: UnifiedEdge[]; nodes: Map<string, UnifiedNode>; query: URLSearchParams;
  children: React.ReactNode; reset: () => void; view: PathView; inspect: number | null; change: (value: PathView) => void;
}) {
  return <aside ref={ref} className={s.review} aria-label="Path inspector">
    <div className={s.tabs} role="group" aria-label="Path details">
      {panels.map(key => key==="Roles" && path[0]?.relationship!=="role_binding" ? null :
        <button key={key} aria-label={key} aria-pressed={view===key} onClick={() => change(key)}>
          {key==="Source evidence" ? "Evidence" : key}
        </button>)}
    </div>
    <div key={JSON.stringify([view, path.map(e => e.id), inspect])} aria-live="polite" className={s.detail} tabIndex={0}>
      {view==="Roles" ? <AccessBindings edge={path[0]!}/> :
        view==="Remediation" ? <section aria-label="Grant review">{children}</section> : <>
        {view==="Activity" && <p>Records apply to individual links. A policy decision alone cannot confirm an action ran.</p>}
        {path.map((edge,i) => {
          const proof = edge.evidence;
          if (inspect !== null && inspect !== i) return null;
          return <section key={edge.id} className={s.receipt}>
            <strong>{i+1} · {nodes.get(edge.source)?.label} → {nodes.get(edge.target)?.label}</strong>
            {view==="Activity" ? <ActivityRecord edge={edge}/> : <>
              <Fields entries={[
                ["Source", text(proof?.source) || "Source unavailable"], ["Basis", evidenceLabel(proof?.tier)],
                ["Instance profile",proof?.instance_profile_arn], ["Action", proof?.action], ["Privilege", proof?.privilege], ["Decision", proof?.decision],
                ["Last seen", edge.last_seen || "Time unknown"], ["Linked finding", proof?.finding_id],
              ]}/>
              <details><summary>Record identifiers</summary>
                <Fields entries={[["From",edge.source],["To",edge.target],["Scan",edge.source_scan_id],["Link",edge.id]]}/>
              </details>
            </>}
          </section>;
        })}
        {inspect !== null && <button onClick={reset}>Show all links</button>}
      </>}
    </div>
    {isStaticDemo() ? <a className={s.target} href={STATIC_DEMO_QUICKSTART_URL}>Try your own scan ↗</a> :
    <Link className={s.target} href={`/findings?${query}`}>Target findings ↗</Link>}
  </aside>;
}
