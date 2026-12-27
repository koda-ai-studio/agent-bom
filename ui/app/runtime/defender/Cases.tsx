import Link from "next/link";
import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import type { components } from "@/lib/api-schema.generated";
import { get, post } from "@/lib/api-transport";
import { root, type Agent, type EventRow, type Proof, type WindowData } from "./model";
import s from "./defender.module.css";

type History = components["schemas"]["DefenderCases"];
type RecordRow = History["records"][number];
const endpoint = root + "/cases";

export function LinkFinding({row, owner, initial}: {row:EventRow; owner:string|null|undefined; initial?:string}) {
  const params = useSearchParams();
  const [finding, set] = useState(initial ?? params.get("finding") ?? "");
  const [state, change] = useState("");
  async function save() {
    if (!finding.trim() || state === "Saving…") return;
    change("Saving…");
    try {
      const result = await post<Proof>(endpoint, {ordinal:row.ingest_ordinal, digest:row.event_digest, finding_id:finding.trim()});
      if (result.tenant_id !== row.tenant_id || result.event_id !== row.event_id || result.agent_id !== row.agent_id || result.tool !== row.tool) throw new Error();
      change("Investigation recorded");
    } catch { change("Save unconfirmed. Check Investigations, the finding ID and retained event before retrying."); }
  }
  return <details>
    <summary>{initial ? "Retest linked finding" : "Link finding"}</summary>
    <p>Review event #{row.ingest_ordinal} for {row.agent_id} with {owner || "the Fleet owner"}. This records your association and checks the isolated quarantine policy. It does not resolve the finding.</p>
    <label>Finding record ID<input readOnly={!!initial} value={finding} maxLength={512} disabled={state==="Saving…"} onChange={e=>{set(e.target.value); change("");}}/></label>
    <button disabled={!finding.trim() || state==="Saving…" || state==="Investigation recorded"} onClick={()=>void save()}>Retest and save</button>
    {state && <p role="status">{state}</p>}
  </details>;
}

function Evidence({item,tenant}:{item:RecordRow; tenant:string}) {
  const [owner,setOwner] = useState("Checking…");
  const [event,setEvent] = useState<EventRow|null>();
  useEffect(()=>{
    const controller = new AbortController();
    const options = {signal:controller.signal,ttlMs:0};
    const id = item.agent_id;
    if (id && id !== "." && id !== "..") {
      get<Agent>("/v1/fleet/"+encodeURIComponent(id),options).then(agent=>{
        if (!controller.signal.aborted) setOwner(agent.tenant_id === tenant && agent.agent_id === id && agent.owner || "Unknown");
      }).catch(()=>setOwner("Unavailable"));
    } else setOwner("Unknown");
    get<WindowData>(root+"?limit=1&before="+(item.ordinal+1), options).then(data=>{
      if (!controller.signal.aborted) setEvent(data.events.find(row=>data.tenant_id===tenant && row.tenant_id===tenant &&
        row.ingest_ordinal===item.ordinal && row.event_digest===item.record_hash && row.event_id===item.event_id &&
        row.agent_id===id && row.tool===item.tool) ?? null);
    }).catch(()=>setEvent(null));
    return ()=>controller.abort();
  },[item,tenant]);
  return <div className={s.review}>
    <strong>Current owner · {owner}</strong>
    <p>{event === undefined ? "Checking event…" : event ? "Matched ledger event · "+event.source_id+" · "+event.event_timestamp : "Original event unavailable or changed. Historical receipt only."}</p>
    <p>Event {item.event_id} · Policy {item.policy_id || "unavailable"}</p>
    {item.resolved_by_scan_id
      ? <p>Finding resolved by scan · {item.resolved_by_scan_id}. Check finding history for later changes.</p>
      : <p>Resolution unverified. Confirm the caller with the Fleet owner, rescan the same scope and retest.</p>}
    <p>The isolated policy check cannot confirm live enforcement.</p>
    {event && <LinkFinding row={event} owner={owner} initial={item.finding_id} key={item.id}/>}
  </div>;
}

export function Cases({tenant}:{tenant:string}) {
  const [offset,move] = useState(0);
  const [history,show] = useState<History|null>();
  const [selected,choose] = useState("");
  useEffect(()=>{
    const controller=new AbortController();
    get<History>(endpoint+"?offset="+offset,{signal:controller.signal,ttlMs:0}).then(data=>{
      if (!controller.signal.aborted) show(data.tenant_id===tenant && Array.isArray(data.records) ? data : null);
    }).catch(()=>{if (!controller.signal.aborted) show(null);});
    return ()=>controller.abort();
  },[offset,tenant]);
  function page(next:number) { choose(""); show(undefined); move(next); }
  if (!history) return <p role="status">{history===null ? "Investigation history unavailable. Check audit access." : "Reading investigations…"}</p>;
  return <div className={s.review}>
    <div className={s.bar}>
      <strong>Investigation history</strong>
      <span>{history.durable ? "Tenant audit log" : "Memory only · lost on restart"}</span>
      <div className={s.pager}>
        <button disabled={!offset} onClick={()=>page(offset-10)}>Previous</button>
        Page {offset/10+1} · 10 per page
        <button disabled={!history.more} onClick={()=>page(offset+10)}>Next</button>
      </div>
    </div>
    <p>Analyst-linked findings · Results reflect the isolated policy at capture time.</p>
    {!history.records.length && <p>No saved investigations on this page. Select an activity and link a finding to get started.</p>}
    {history.records.map(item=><div key={item.id}>
      <div className={s.bar}>
        <div><Link href={"/findings?finding="+encodeURIComponent(item.finding_id)}>{item.finding_id}</Link>
          <small>{item.severity || "Unrated"} · {item.captured_at}</small></div>
        <div><strong>{item.agent_id || "Unknown agent"} → {item.tool || "Unknown tool"}</strong>
          <small>{item.decision} · {item.outcome==="policy_verified" ? "Isolated policy verified" : item.outcome.replaceAll("_"," ")}</small></div>
        <button aria-expanded={selected===item.id} onClick={()=>choose(selected===item.id ? "" : item.id)}>Review event #{item.ordinal}</button>
      </div>
      {selected===item.id && <Evidence item={item} tenant={tenant}/>}
    </div>)}
  </div>;
}
