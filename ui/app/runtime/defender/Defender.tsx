"use client";

import { useEffect, useMemo, useState } from "react";
import { ArrowRight, ChevronLeft, ChevronRight, RefreshCw, ShieldCheck, UserRound } from "lucide-react";
import { useAuthState } from "@/components/auth-provider";
import { get } from "@/lib/api-transport";
import { root, sessions, signal, when, type WindowData } from "./model";
import { Cases } from "./Cases";
import { Review } from "./Review";
import s from "./defender.module.css";

export default function Defender() {
  const { session } = useAuthState();
  return <Window key={JSON.stringify([session?.tenant_id, session?.subject])} tenant={session?.tenant_id} />;
}

function Window({ tenant }: { tenant: string | undefined }) {
  const {hasCapability} = useAuthState();
  const [saved, switchView] = useState(false);
  const history = saved && hasCapability("fleet.manage");
  const [query, load] = useState<{before?: number}>({});
  const [data, setData] = useState<WindowData>();
  const [failed, fail] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    get<WindowData>(root + (query.before ? "?before=" + query.before : ""), { signal, ttlMs: 0 })
      .then(page => {
        if (signal.aborted) return;
        if (!page.tenant_id || (tenant && page.tenant_id !== tenant) || !Array.isArray(page.events) ||
          page.events.length > 100 || page.events.some(r => r.tenant_id !== page.tenant_id ||
            !Number.isSafeInteger(r.ingest_ordinal) || !/^[a-f0-9]{64}$/.test(r.event_digest))) {
          fail(true);
        } else setData(page);
      }).catch(() => { if (!signal.aborted) fail(true); });
    return () => controller.abort();
  }, [query, tenant]);
  function open(before?: number) {
    fail(false);
    setData(undefined);
    load(before ? {before} : {});
  }
  return <section className={s.panel} aria-label="Defender investigation">
    <header className={s.bar}>
      <h2><ShieldCheck size={18}/> Defender</h2>
      {!history && data && <span>{data.events.length} records · {query.before ? "Older window" : "Latest window"} · {data.tenant_id}</span>}
      <div className={s.actions}>
        {hasCapability("fleet.manage") && <button onClick={()=>switchView(!saved)}>{history ? "Activity" : "Investigations"}</button>}
        {!history && <><button onClick={() => open()}><RefreshCw size={14}/>{query.before ? "Newest" : "Refresh"}</button>
        <button disabled={!data?.older_than} onClick={() => open(data?.older_than ?? undefined)}>Older <ChevronRight size={14}/></button></>}
      </div>
    </header>
    {history && (tenant || data?.tenant_id) ? <Cases tenant={(tenant || data?.tenant_id)!}/> : failed ? <p role="alert">Cannot verify activity. Check gateway read access and refresh the latest window.</p>
      : !data ? <p role="status">Reading gateway evidence…</p>
      : !data.events.length ? <p>No retained decisions. Connect a gateway and submit activity to start investigating.</p>
      : <Investigation data={data}/>}
  </section>;
}

function Pager({start, size, total, move, label}: {
  start:number; size:number; total:number; move:(index:number)=>void; label:string;
}) {
  return <div className={s.pager}>
    <button aria-label={"Previous " + label} disabled={!start} onClick={() => move(start-size)}><ChevronLeft size={15}/></button>
    {start+1}–{Math.min(total,start+size)} of {total} {total === 1 ? label.slice(0,-1) : label}
    <button aria-label={"Next " + label} disabled={start+size>=total} onClick={() => move(start+size)}><ChevronRight size={15}/></button>
  </div>;
}

function Investigation({data}: {data:WindowData}) {
  const groups = useMemo(() => sessions(data.events), [data]);
  const [search, filter] = useState("");
  const [offset, move] = useState(0);
  const [choice, choose] = useState<{key:string; ordinal:number}>();
  const matches = groups.filter(g => g.events.some(e =>
    [e.agent_id,e.identity_id,e.session_id,e.tool,e.upstream,e.source_id,signal(e)]
      .some(t => t.toLowerCase().includes(search.trim().toLowerCase()))));
  const group = matches.find(g => g.key === choice?.key) ?? matches[offset];
  const events = group?.events ?? [];
  const row = events.find(e => e.ingest_ordinal === choice?.ordinal) ?? group?.first;
  const start = Math.floor(events.findIndex(e => e === row)/4)*4;
  function select(index:number) {
    if (group) choose({key:group.key,ordinal:events[index]!.ingest_ordinal});
  }
  function pivot(term:string) { filter(term); move(0); choose(undefined); }
  return <div className={s.grid}>
    <div className={s.queue}>
      <input aria-label="Filter sessions" type="search" placeholder="Agent, tool or decision" value={search}
        onChange={e => pivot(e.target.value)}/>
      {matches.slice(offset,offset+5).map(({key,first,flagged,events}) =>
        <button key={key} aria-pressed={key === group?.key} onClick={() => choose({key, ordinal:first.ingest_ordinal})}>
          <strong>{first.agent_id || "Unknown agent"}</strong>
          <span>{first.session_id || "No session"} · {events.length} {events.length === 1 ? "record" : "records"}</span>
          <small>{flagged ? signal(first) : "Activity"} · {first.source_id}</small>
        </button>)}
      {matches.length ? <Pager start={offset} size={5} total={matches.length} label="sessions" move={i => { move(i); choose(undefined); }}/>
       : <p>No matches in this window.</p>}
    </div>
    {row && <div className={s.body}>
      <div className={s.bar}><strong>{row.session_id || "Session not recorded"}</strong>
        <span>{group?.denied} denied · {group?.flagged} for review</span>
        <button onClick={() => pivot(row.agent_id)}>Find agent</button>
      </div>
      <div className={s.flow} role="group" aria-label="Reported gateway routes">
        <div className={s.node}><small><UserRound size={14}/> Reported agent</small>
          <strong>{row.agent_id || "Unknown"}</strong>
          <span>{row.identity_id || "Identity missing"}</span>
          <small>via {row.source_id}</small>
        </div>
        <div className={s.branches}>
          {events.slice(start,start+4).map((event,i) =>
            <button key={event.ingest_ordinal} aria-pressed={event === row} onClick={() => select(start+i)}>
              <span>{event.upstream || "Upstream unknown"}<ArrowRight size={14}/><strong>{event.tool || "Tool unknown"}</strong></span>
              <small>#{event.ingest_ordinal} · {when(event.event_timestamp)}</small>
              <b data-denied={event.decision === "deny"}>{signal(event)}</b>
            </button>)}
        </div>
      </div>
      <Pager start={start} size={4} total={events.length} move={select} label="records"/>
      <Review key={row.ingest_ordinal} row={row} ai={data.ai_enabled}/>
    </div>}
  </div>;
}
