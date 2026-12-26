import type { UnifiedEdge, UnifiedNode } from "@/lib/graph-schema";
import { reviewStep } from "@/lib/access-investigation";
import { evidenceLabel } from "@/lib/access-receipts";
import { verb } from "./access-map";
import s from "./access-investigation.module.css";

type Route = UnifiedEdge[];
const text = (v:unknown) => typeof v === "string" ? v : "";

export function AccessDefense({path,paths,nodes,inspect,focus,go}:{
  path:Route; paths:Route[]; nodes:Map<string,UnifiedNode>; inspect:number|null;
  focus:(i:number)=>void; go:(i:number)=>void;
}) {
  const pos=inspect ?? path.length-1;
  const link=path[pos]!;
  const source=nodes.get(link.source)!, target=nodes.get(link.target)!;
  const placement = link.relationship==="member_of" && target.entity_type==="account";
  const action=text(link.evidence?.action) || text(link.evidence?.privilege);
  const grants=link.relationship==="role_binding" ? [] : [link.evidence?.authorization_decisions,link.evidence?.grant_receipts].flatMap(list=>
    Array.isArray(list)?list.slice(0,16).filter(item=>item && typeof item==="object"):[]);
  const owner=text(target.attributes?.owner) || "Unassigned";
  const alternatives=paths.filter(p => p[0]!.source===path[0]!.source && p.at(-1)!.target===path.at(-1)!.target
    && p[0]!.source_scan_id===link.source_scan_id && !p.includes(link));
  return <div className={s.defense}>
    <div className={s.line}>
      <strong>Review a change</strong><small>Read-only · No policies changed</small>
    </div>
    <div className={s.buttons} role="group" aria-label="Review link">
      {path.map((edge,i)=><button key={edge.id} aria-pressed={i===pos} onClick={()=>focus(i)}>{i+1} · {verb(edge)}</button>)}
    </div>
    <strong>{source.label} → {target.label}</strong>
    <p>{evidenceLabel(link.evidence?.tier)} · {text(link.evidence?.source) || "Source unknown"} · Target owner · {owner}</p>
    <p>{action && <>Review <b>{action}</b> on this target. </>}{placement
      ? "Verify this identity in the recorded account. Account membership alone grants no resource access. Review the identity’s policies and bindings before changing permissions."
      : reviewStep([link])}</p>
    {grants.map((record,i)=>{
      const ids=Array.isArray(record.binding_ids)?record.binding_ids.slice(0,16).map(text).filter(Boolean):[];
      const details=[text(record.provider),text(record.action),text(record.privilege),text(record.resource),text(record.object_fqn),...ids].filter(Boolean);
      return details.length>0 && <p key={i}><b>Grant {i+1}</b> · {details.join(" · ")}</p>;
    })}
    {alternatives.length > 0 && <div className={s.buttons}>
      <strong>{alternatives.length} other route{alternatives.length===1?"":"s"} between these assets {alternatives.length===1?"bypasses":"bypass"} this link in the loaded scan.</strong>
      <button onClick={()=>go(paths.indexOf(alternatives[0]!))}>Inspect alternative</button>
    </div>}
    <p>Confirm the owner and required callers before changing the source. Rescan the same scope, check alternate routes and verify that approved workloads still run. Missing evidence leaves the review open.</p>
    <details><summary>Change references</summary>
      <dl className={s.fields}>{[["From",link.source],["To",link.target],["Link",link.id],["Scan",link.source_scan_id],["Policy",text(link.evidence?.policy_id)],["Binding",text(link.evidence?.binding_id)]].map(([key,value])=>
        value && <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
    </details>
  </div>;
}
