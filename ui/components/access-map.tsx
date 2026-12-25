import { AccessProvider } from "./access-provider";
import { type CSSProperties } from "react";
import { assetIcon } from "@/lib/asset-icon-registry";
import { roleBindings } from "@/lib/access-bindings";
import { evidenceLabel } from "@/lib/access-receipts";
import type { UnifiedEdge, UnifiedNode } from "@/lib/graph-schema";
import { branchLayout } from "@/lib/access-branches";
import s from "./access-investigation.module.css";
import m from "./access-map.module.css";

export function verb(edge: UnifiedEdge) {
  const roles = roleBindings(edge);
  if (roles.length > 1) return `${roles.length} roles`;
  const first = roles[0];
  if (first) return first.role_name || (first.provider === "gcp" ? first.role_id.split("/").at(-1) || "1 role" : "1 role");
  return edge.relationship === "exposes_cred" ? "references key" : edge.relationship.replaceAll("_"," ");
}

function assetScope(node: UnifiedNode) {
  const {attributes:a, dimensions:d} = node;
  const level = a?.privilege_level;
  return [d?.cloud_provider || a?.cloud_provider, a?.account_id, a?.region, d?.environment,
    level === "admin" || level === "write" ? level + " estimate" : null]
    .filter(x => typeof x === "string" && x).join(" · ");
}

export function AssetCard({node, root, select, active=true}:{
  node:UnifiedNode; root:string; select:(id:string)=>void; active?:boolean;
}) {
  const {id, attributes:a, dimensions:d} = node;
  const Icon = assetIcon({entityType:node.entity_type, attributes:a});
  const context = [a?.resource_type, ...(Array.isArray(a?.compliance_tags) ? a.compliance_tags.slice(0,2) : [])]
    .filter(x=>typeof x==="string").join(" · ");
  const scope = assetScope(node) || context || "Scope not recorded";
  return <button className={s.node} data-active={active} aria-pressed={id===root} onClick={()=>select(id)} title={[node.label,scope,id].join("\n")}>
    <Icon aria-hidden="true"/>
    <small><AccessProvider provider={d?.cloud_provider || a?.cloud_provider}/>{node.entity_type.replaceAll("_"," ")}</small>
    <strong>{node.label}</strong>
    <span>{scope}</span>
  </button>;
}

const middle = (cell:{first:number;last:number}) => (cell.first + cell.last + 1) / 2;
type Route = UnifiedEdge[];
export function AccessMap({routes,path,nodes,root,reverse,select,inspect,open}:{
  routes:Route[];path:Route;nodes:Map<string,UnifiedNode>;root:string;reverse:boolean;
  select:(id:string)=>void;inspect:number|null;open:(path:Route,i:number)=>void;
}) {
  const {depth,cells,wires} = branchLayout(routes,reverse);
  return <>
    <div className={m.compact} role="group" aria-label="Branch overview">
      {routes.map((route,i)=><div key={i} data-active={path===route}>
        {[route[0]!.source,...route.map(e=>e.target)].map((id,j)=>{
          const edge=route[j], node=nodes.get(id)!;
          return <div key={id}>
            <button className={m.name} title={id} onClick={()=>select(id)}>{node.label}
              <small><AccessProvider provider={node.dimensions?.cloud_provider || node.attributes?.cloud_provider}/>{[node.entity_type.replaceAll("_"," "),assetScope(node)].filter(x=>typeof x==="string" && x).join(" · ")}</small>
            </button>
            {edge && <button className={m.pill} onClick={()=>open(route,j)}
              aria-pressed={route===path && inspect===j}
              aria-label={`Inspect link ${j+1} · ${node.label} → ${nodes.get(edge.target)?.label}`}>↓ {verb(edge)}</button>}
          </div>;
        })}
      </div>)}
    </div>
    <div className={m.viewport} role="group" aria-label="Branch map" tabIndex={0}>
    <div className={m.grid} style={{"--graph-cols":depth+1,"--graph-rows":routes.length} as CSSProperties}>
      {wires.map(({edge,from,to,routes:via},i)=>{
        const active=via.includes(path);
        const route=active?path:via[0]!;
        const step=route.indexOf(edge);
        const y1=middle(from),y2=middle(to);
        // Symmetric control points put the curve midpoint halfway between rows.
        const y=(y1+y2)/2;
        const basis=evidenceLabel(edge.evidence?.tier);
        return <div className={m.link} data-active={active} key={i} data-basis={basis}
          style={{gridColumn:2*to.level}}>
          <svg aria-hidden="true" preserveAspectRatio="none" viewBox={`0 0 100 ${routes.length*100}`}>
            <path d={`M0 ${100*y1} C50 ${100*y1} 50 ${100*y2} 100 ${100*y2}`} vectorEffect="non-scaling-stroke"/>
            <path d={`M94 ${100*y2-3} l5 3 -5 3`} vectorEffect="non-scaling-stroke"/>
          </svg>
          <button title={verb(edge)} aria-pressed={active && inspect===step}
            aria-label={`Inspect link ${step+1} · ${nodes.get(edge.source)?.label} → ${nodes.get(edge.target)?.label} · ${verb(edge)} · ${basis}`}
            onClick={()=>open(route,step)} style={{top:`${100*y/routes.length}%`}}>
            {verb(edge)}
          </button>
        </div>;
      })}
      {cells.map((cell,i)=><div key={i} className={m.cell} style={{gridColumn:2*cell.level+1,top:`${100*middle(cell)/routes.length}%`}}>
        <AssetCard node={nodes.get(cell.id)!} root={root} select={select} active={cell.routes.includes(path)}/>
      </div>)}
    </div>
  </div></>;
}
