"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { accessPaths, type TraceGraph } from "@/lib/access-investigation";
import { isStaticDemo, staticDemoFetch } from "@/lib/static-demo";
import { TracePanel } from "./access-trace";
import { GraphLensSwitcher } from "./graph-lens-switcher";
import s from "./access-investigation.module.css";

type Focus = { root: string; reverse: boolean; family: "Access" | "Configuration" };

// The bundled sample fits one trace budget. Never treat a live graph, a
// different scan or an oversized recording as this offline walkthrough.
export function sampleMatches(graph: TraceGraph, scan: string | null) {
  return typeof graph?.scan_id === "string" && !!graph.scan_id.trim() && (scan === null || scan === graph.scan_id) &&
    Number.isFinite(Date.parse(graph.created_at)) &&
    Array.isArray(graph.nodes) && graph.nodes.length > 0 && graph.nodes.length <= 96 &&
    graph.nodes.every(node => typeof node?.id === "string" && !!node.id.trim() &&
      typeof node.label === "string" && typeof node.entity_type === "string") &&
    Array.isArray(graph.edges) && graph.edges.length > 0 && graph.edges.length <= 192 &&
    graph.edges.every(edge => edge?.evidence?.simulated === true && edge.source_scan_id === graph.scan_id);
}

export default function AccessSample() {
  const params = useSearchParams();
  const scan = params.get("scan");
  const [graph, setGraph] = useState<TraceGraph | null>();
  useEffect(() => {
    if (!isStaticDemo()) return;
    const controller = new AbortController();
    const { signal } = controller;
    staticDemoFetch("/v1/graph/attack-paths", { signal }, "GET")
      .then(response => response.json())
      .then(data => { if (!signal.aborted) setGraph(sampleMatches(data,scan) ? data : null); })
      .catch(() => { if (!signal.aborted) setGraph(null); });
    return () => controller.abort();
  }, [scan]);

  return <main className={s.workspace}>
    <div className={s.line}>
      <h1 className="text-lg font-semibold">Investigation</h1>
      <GraphLensSwitcher scanId={graph?.scan_id}/>
    </div>
    {graph === undefined ? <p role="status">Opening sample evidence…</p> : !graph || (scan !== null && graph.scan_id !== scan) ?
      <p role="alert">This snapshot is unavailable in the sample.</p> :
      <Walkthrough graph={graph} initial={params.get("node") || params.get("root")}/>}
  </main>;
}

// Rank starting points from eligible links. Sample facts alone determine
// the routes, including which endpoints have more than one direct link.
function suggested(graph: TraceGraph, family: Focus["family"]) {
  const at = Date.parse(graph.created_at);
  const ranked = graph.nodes.map(({id}) => {
    const { paths } = accessPaths(graph,id,true,family,at);
    const direct = paths.filter(path => path.length === 1).length;
    return { id, direct, count: paths.length };
  });
  return ranked.sort((a,b) => b.direct-a.direct || b.count-a.count)[0]!.id;
}

function Walkthrough({graph,initial}: {graph: TraceGraph; initial: string | null}) {
  const [focus, setFocus] = useState<Focus>(() => ({
    root:initial || suggested(graph,"Access"), reverse:true, family:"Access",
  }));
  const [history, setHistory] = useState<Focus[]>([]);
  const {root,reverse,family} = focus;
  const result = accessPaths(graph,root,reverse,family,Date.parse(graph.created_at));
  function visit(next: Focus) {
    if (next.root === root && next.family === family && next.reverse === reverse) return;
    setHistory([...history.slice(-19),focus]);
    setFocus(next);
  }
  const select = (id:string) => visit({...focus,root:id});
  return <section className={s.panel} aria-label="Access investigation">
    <div className={s.line}>
      <strong>Sample investigation</strong>
      <div className={s.buttons}>
        <button onClick={()=>visit({root:suggested(graph,"Access"),family:"Access",reverse:true})}>Trace a role</button>
        <button onClick={()=>visit({root:suggested(graph,"Configuration"),family:"Configuration",reverse:true})}>Compare configurations</button>
      </div>
    </div>
    <small>Simulated snapshot · Choose a link for evidence or Defend for a proposed change. Effective permissions and runtime use are unverified.</small>
    <div className={s.line}>
      <select className={s.sampleAsset} aria-label="Sample asset" value={root} onChange={e=>select(e.target.value)}>
        {!result.nodes.has(root) && <option value={root}>Unavailable asset</option>}
        {Array.from(result.nodes.values(),node=><option key={node.id} value={node.id}>{node.label} · {node.entity_type.replaceAll("_"," ")}</option>)}
      </select>
      <div className={s.buttons}>
        {history.length>0 && <button onClick={()=>{ setFocus(history.at(-1)!); setHistory(history.slice(0,-1)); }}>← Back</button>}
        {(["Access","Configuration"] as const).map(f=><button key={f} aria-pressed={family===f} onClick={()=>visit({...focus,family:f})}>{f}</button>)}
      </div>
      <div className={s.buttons}>
        <button aria-pressed={reverse} onClick={()=>visit({...focus,reverse:true})}>Incoming</button>
        <button aria-pressed={!reverse} onClick={()=>visit({...focus,reverse:false})}>Outgoing</button>
      </div>
    </div>
    {result.nodes.has(root) ? <TracePanel key={JSON.stringify(focus)} {...focus} select={select} result={{...result,graph}} sample/> :
      <p role="alert">This asset is unavailable. Choose a sample asset.</p>}
  </section>;
}
