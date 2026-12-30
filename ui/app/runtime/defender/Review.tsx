import { useEffect, useState } from "react";
import { LinkFinding } from "./Cases";
import Link from "next/link";
import { useAuthState } from "@/components/auth-provider";
import { get, post } from "@/lib/api-transport";
import { development, root, signal, type Agent, type EventRow, type Plan, type Proof } from "./model";
import s from "./defender.module.css";

const outcomes = {
  policy_verified: "Isolated policy verified",
  inconclusive: "Inconclusive · inspect Fleet and the active policy",
  unmatched: "No matching fleet agent",
  not_quarantined: "No active quarantine found",
};

function Receipt({proof}: {proof:Proof}) {
  return <div role="status">
    <strong>{outcomes[proof.outcome]}</strong>
    <p>{proof.agent_id} · {proof.tool} · {proof.checked_at}</p>
    {proof.policy_id && <p>{proof.policy_id}</p>}
    {proof.target_denied != null && <p>Target {proof.target_denied ? "denied" : "allowed"} · Control {proof.control_allowed ? "allowed" : "denied"}</p>}
  </div>;
}

export function Review({row,ai}: {row:EventRow;ai:boolean}) {
  const {hasCapability} = useAuthState();
  const admin = hasCapability("fleet.manage");
  const [agent, match] = useState<Agent|null>();
  const [response, respond] = useState(false);
  const [confirm, type] = useState("");
  const [pending, wait] = useState("");
  const [message, notify] = useState("");
  const [proof, verify] = useState<Proof>();
  const [plan, prioritize] = useState<Plan>();
  const [changed, reload] = useState(0);
  const id = row.agent_id;
  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    if (id && id !== "." && id !== "..") {
      get<Agent>("/v1/fleet/" + encodeURIComponent(id), {signal, ttlMs:0})
        .then(a => { if (!signal.aborted) match(a.tenant_id === row.tenant_id && a.agent_id === id ? a : null); })
        .catch(() => { if (!signal.aborted) match(null); });
    }
    return () => controller.abort();
  }, [id, row.tenant_id, changed]);

  const repair = agent?.lifecycle_state === "quarantined";
  const allowed = agent && !development(row) && agent.lifecycle_state !== "decommissioned" && (!repair || proof?.outcome === "inconclusive");
  async function act(task:"brief"|"contain"|"retest") {
    if (!admin || pending) return;
    const ref = {ordinal:row.ingest_ordinal,digest:row.event_digest};
    wait(task);
    notify("");
    try {
      if (task === "brief") {
        prioritize(await post<Plan>(root+"/brief", ref));
      } else if (task === "contain") {
        if (!allowed || confirm !== id) return;
        verify(undefined);
        await post(root+"/contain", {...ref,agent_id:confirm,updated_at:agent.updated_at});
        notify("Quarantine requested. Retest the policy before relying on it.");
      } else {
        verify(undefined);
        const result = await post<Proof>(root+"/retest",ref);
        if (result.tenant_id !== row.tenant_id || result.agent_id !== id || result.event_id !== row.event_id || result.tool !== row.tool) {
          throw new Error("Unrelated receipt");
        }
        verify(result);
      }
    } catch {
      notify(task === "brief" ? "AI unavailable. Continue with the evidence below."
        : "Outcome unknown. Check Fleet and refresh before retrying.");
    } finally {
      if (task === "contain") { type(""); match(undefined); reload(value => value + 1); }
      wait("");
    }
  }

  const checks = {
    identity: <div><small>Fleet identity</small><strong>{!id || agent === null ? "Match unavailable" : agent ? agent.name : "Checking…"}</strong>
      {agent && <span>{agent.lifecycle_state} · {agent.owner || "Owner unknown"}</span>}</div>,
    policy: <div><small>Recorded policy</small><strong>{row.policy_ids.join(", ") || row.policy_id || "No policy ID"}</strong>
      <span>{row.profile_id || row.policy_source || "Source unknown"}{row.profile_revision ? " · v"+row.profile_revision : ""}</span></div>,
    activity: <div><small>Decision</small><strong>{signal(row)}</strong><span>{row.reason_code || row.event_type.replace(/^gateway\./,"").replaceAll("_"," ")}</span></div>
  };
  const order:Plan["order"] = plan?.order ?? ["activity","identity","policy"];
  return <div className={s.review}>
    <div className={s.actions}>
      <button aria-pressed={!response} onClick={() => respond(false)}>Evidence</button>
      <button aria-pressed={response} onClick={() => respond(true)}>Response & retest</button>
      {admin && ai && !response && <button disabled={!!pending} onClick={() => void act("brief")}>Prioritize with AI</button>}
    </div>
    {pending && <p role="status">Working on {pending === "brief" ? "review order" : pending === "contain" ? "quarantine" : "policy retest"}…</p>}
    {message && <p role="status">{message}</p>}
    {!response ? <>
      {plan && <small>AI review order · advisory only</small>}
      <div className={s.checks}>{order.map(k => <div key={k}>{checks[k]}</div>)}</div>
      <p>Producer {row.submission_provenance?.producer_assurance === "caller_asserted" ? "self-reported" : "unknown"} · Confirm the identity independently in <Link href="/fleet">Fleet</Link>.</p>
      {admin && <LinkFinding row={row} owner={agent?.owner}/>}
      <details><summary>Source evidence · #{row.ingest_ordinal}</summary>
        <p>{row.event_type} · {row.decision} · {row.event_timestamp}</p>
        <p>Event {row.event_id} · Trace {row.trace_id || "unavailable"} · Ingested {row.ingested_at}</p>
        <p>Digest {row.event_digest}</p>
      </details>
    </> : <>
      <p>Confirm <strong>{id}</strong> against <Link href="/fleet">Fleet</Link> and the gateway audit trail. Check the policy scope and contact {agent?.owner || "the service owner"} before interrupting workloads.</p>
      {!admin ? <p>Administrator access is required for containment and retesting.</p> : <>
        {allowed ? <details><summary>{repair ? "Repair quarantine policy" : "Quarantine this fleet agent"}</summary>
          <p>Blocks every tool for this exact ID on enforcing gateways. Review and restore the lifecycle state in Fleet to roll back.</p>
          <label>Type the agent ID to confirm<input autoComplete="off" value={confirm} onChange={e => type(e.target.value)}/></label>
          <button disabled={!!pending || confirm !== id} onClick={() => void act("contain")}>Confirm quarantine</button>
        </details> : <p>{development(row) ? "Development evidence cannot initiate quarantine." : agent ? "Fleet state · "+agent.lifecycle_state : "Exact fleet match required."}</p>}
        <button disabled={!!pending} onClick={() => void act("retest")}>Retest quarantine policy</button>
        <p>Tests this tool against the isolated policy and an unrelated control ID. No tool runs. Verify enforcement separately on the live gateway.</p>
        {proof && <Receipt proof={proof}/>}
      </>}
    </>}
  </div>;
}
