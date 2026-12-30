import { Fragment, useEffect, useRef, useState } from "react";
import { AccessPathReview, type PathView } from "./access-path-review";
import { evidenceLabel } from "@/lib/access-receipts";
import { ArrowRight, ChevronLeft, ChevronRight } from "lucide-react";
import { api, type InventoryAssetsResponse } from "@/lib/api";
import { branchRoutes, PAGE_SIZE } from "@/lib/access-branches";
import { AccessMap, AssetCard, verb } from "./access-map";
import { AccessDefense } from "./access-defense";
import { accessPaths, type Family, type TraceGraph, relations } from "@/lib/access-investigation";
import s from "./access-investigation.module.css";

type Trace = ReturnType<typeof accessPaths> & { graph: TraceGraph };

export function AccessTrace({ page, root, reverse, family, select }: {
  page: InventoryAssetsResponse; root: string; reverse: boolean; family: Family; select: (id: string) => void;
}) {
  const [result, setResult] = useState<Trace | null>();
  useEffect(() => {
    const controller = new AbortController();
    const direction = reverse ? "reverse" : "forward";
    api.queryGraph({
      scan_id: page.scan_id, snapshot_generation: page.snapshot_generation!, roots: [root], direction,
      max_nodes: 96, max_edges: 192, max_depth: family==="Bindings" ? 1 : 3, timeout_ms: 2500, relationship_types: relations[family],
      include_roots: true, traversable_only: family!=="Bindings", include_attack_paths: false,
    }, { signal: controller.signal }).then(graph => {
      if (controller.signal.aborted) return;
      if (graph.scan_id !== page.scan_id || graph.tenant_id !== page.tenant_id || graph.snapshot_generation !== page.snapshot_generation
        || graph.roots.length !== 1 || graph.roots[0] !== root || graph.direction !== direction) return setResult(null);
      setResult({ ...accessPaths(graph, root, reverse, family, Date.parse(page.created_at || "")), graph });
    }).catch(() => { if (!controller.signal.aborted) setResult(null); });
    return () => controller.abort();
  }, [page, root, reverse, family]);

  if (result === undefined) return <p role="status">Tracing {family.toLowerCase()} links…</p>;
  if (!result || !result.nodes.has(root)) return <p role="alert">This asset or snapshot is unavailable. Refresh the inventory or choose an active asset.</p>;
  return <TracePanel result={result} root={root} reverse={reverse} family={family} select={select}/>;
}

export function TracePanel({result, root, reverse, family, select, sample}: {
  result: Trace; root: string; reverse: boolean; family: Family; select: (id: string) => void; sample?: boolean;
}) {
  const [index, setIndex] = useState(0);
  const [view, change] = useState<PathView>(family==="Bindings" ? "Roles" : "Source evidence");
  const [inspect, focus] = useState<number | null>(null);
  const [single, isolate] = useState(false);
  const [layout, display] = useState<"both" | "graph" | "details">("both");
  const inspector = useRef<HTMLElement>(null);
  const expanded = layout!=="graph";
  const canvas = layout!=="details";
  const defend = view==="Remediation";
  function show(next: PathView) {
    change(next);
    if (!expanded) display("both");
    // Reveal the inspector only on explicit requests, after a hidden panel mounts.
    requestAnimationFrame(() => inspector.current?.scrollIntoView?.({ block: "nearest" }));
  }
  function go(next: number) {
    setIndex(next);
    focus(null);
  }
  const { nodes, paths, graph, limited } = result;
  const path = paths[index];
  const current = nodes.get(root)!;
  const analysis = graph.stats?.analysis_status?.effective_permissions;
  const partial = limited || graph.depth_limited || graph.truncated || graph.completeness?.complete === false || graph.completeness?.edges_truncated;
  const sequence = path ? [path[0]!.source, ...path.map(e => e.target)] : [root];
  const target = sequence.at(-1)!;

  const branches = branchRoutes(paths,reverse);
  const branch = path ? branches.indexOf(path) : -1;
  const start = Math.max(0,Math.floor(branch/PAGE_SIZE)*PAGE_SIZE);
  const pageRoutes = branches.slice(start,start+PAGE_SIZE);
  const map = !single && branch>=0 && branches.length>1;
  const visible = map ? pageRoutes.flat() : path ?? [];
  const assets = new Set([root,...visible.flatMap(e=>[e.source,e.target])]);
  function open(route:typeof paths[number], i:number) {
    setIndex(paths.indexOf(route));
    show("Source evidence");
    focus(i);
  }
  function showMap() {
    isolate(false);
    if (branch<0 && path) {
      const route=branches.find(p=>path.every(e=>p.includes(e)));
      if (route) go(paths.indexOf(route));
    }
  }
  const links=new Set(visible).size;
  const query = new URLSearchParams({ scan: graph.scan_id, asset: target });
  return <>
    <div className={s.line}>
      <h2>{family==="Bindings" ? (reverse ? "Who has a role on" : "Where are roles assigned to")
        : family==="Configuration" ? (reverse ? "What links to" : "What is linked from")
        : reverse ? "What reaches" : "What can be reached from"} {current.label}?</h2>
      {path && <div className={s.buttons}>
        <button disabled={!index} aria-label="Previous path" onClick={() => go(index-1)}><ChevronLeft size={16}/></button>
        <span aria-live="polite">Path {index+1} of {paths.length}{partial ? "+" : ""}</span>
        <button disabled={index+1 >= paths.length} aria-label="Next path" onClick={() => go(index+1)}><ChevronRight size={16}/></button>
      </div>}
    </div>
    {result.crossScan && <p role="status" className={s.warn}>
      Some links continue in a different scan. Select the intermediate asset to inspect those links separately.
    </p>}
    {result.unassignedReference && <p role="status" className={s.warn}>
      Some credential links stop at the server. Check which agent configured each reference before attributing it to a caller.
    </p>}
    {result.unverified > 0 && <p role="status" className={s.warn}>
      Privilege estimates hidden · Rescan with resource grants to verify access.
    </p>}
    {partial && <p role="status" className={s.warn}>Partial view · More paths may exist. Select an intermediate node to continue.</p>}
    {family === "Access" && current.entity_type === "account" && <p className={s.warn}>See Configuration for identities in this account. Placement alone does not grant access.</p>}
    {family === "Bindings" && <p className={s.warn}>Direct cloud assignments only. A role can be limited by conditions or denies. Effective access and runtime use remain unconfirmed.</p>}
    {!sample && family === "Access" && analysis?.status !== "complete" && <p className={s.warn}>
      Permission analysis {analysis?.status?.replaceAll("_", " ") ?? "unavailable"}
      {analysis?.observed?.incomplete_principals ? ` · ${analysis.observed.incomplete_principals} incomplete principals` : ""}. Review source grants.
    </p>}
    {path && <div className={s.line}>
      <div className={s.buttons} role="group" aria-label="Investigation mode">
        <button aria-pressed={!defend} onClick={()=>show(family==="Bindings" ? "Roles" : "Source evidence")}>Scan</button>
        <button aria-pressed={defend} onClick={()=>show("Remediation")}>Defend</button>
      </div>
      {branches.length>1 && <div className={s.buttons} role="group" aria-label="Graph view">
        <button aria-pressed={map} onClick={showMap}>Map</button>
        <button aria-pressed={!map} onClick={()=>isolate(true)}>Selected path</button>
      </div>}
      <div className={s.buttons}>
        <button aria-expanded={canvas} onClick={()=>display(canvas ? "details" : "both")}>{canvas ? "Hide" : "Show"} graph</button>
        <button aria-expanded={expanded} onClick={()=>expanded ? display("graph") : show(view)}>{expanded ? "Hide" : "Show"} details</button>
      </div>
    </div>}
    <div className={s.split}>
    {canvas && <div className={s.canvas}>
      <div className={s.legend}>
        <strong>{assets.size} {assets.size===1?"asset":"assets"} · {links} {links===1?"link":"links"}</strong>
        {Array.from(new Set(visible.map(e => evidenceLabel(e.evidence?.tier)))).map(label =>
          <span key={label} data-basis={label}>{label}</span>)}
        {path && <small>Choose an asset to pivot or a link to inspect</small>}
      </div>
      {map && path ? <AccessMap routes={pageRoutes} nodes={nodes} path={path} root={root} reverse={reverse}
        inspect={defend ? inspect ?? path.length-1 : inspect} select={select} open={open}/> :
      <div className={s.flow}>
      {sequence.map((id, i) => {
        const edge = path?.[i];
        return <Fragment key={id}>
          <AssetCard node={nodes.get(id)!} root={root} select={select}/>
          {edge && <button className={s.edge} aria-pressed={(defend ? inspect ?? path!.length-1 : inspect)===i}
            aria-label={`Inspect link ${i+1} · ${edge.relationship.replaceAll("_"," ")}`}
            data-basis={evidenceLabel(edge.evidence?.tier)}
            onClick={() => open(path!,i)}>
            <strong>{verb(edge)}</strong>
            <ArrowRight size={18} aria-hidden="true"/>
            <small>{evidenceLabel(edge.evidence?.tier)}</small>
          </button>}
        </Fragment>;
      })}
      </div>}
      {map && <div className={s.pages}>
        <button disabled={!start} onClick={()=>go(paths.indexOf(branches[start-PAGE_SIZE]!))}>Previous branches</button>
        <small>Branches {start+1}–{start+pageRoutes.length} of {branches.length}{partial?"+":""} · {PAGE_SIZE} per page</small>
        <button disabled={start+PAGE_SIZE>=branches.length} onClick={()=>go(paths.indexOf(branches[start+PAGE_SIZE]!))}>Next branches</button>
      </div>}
    </div>}
    {path && expanded && <AccessPathReview ref={inspector} path={path} nodes={nodes} view={view} query={query}
      inspect={inspect} change={change} reset={()=>focus(null)}>
      {defend && <AccessDefense path={path} paths={paths} inspect={inspect} nodes={nodes} focus={focus} go={go}/>}
    </AccessPathReview>}
    </div>
    {!path && <p>No eligible {family==="Bindings" ? "role assignments" : family.toLowerCase()+" links"} in this direction. Switch direction or relationship type. Missing evidence cannot rule out access.</p>}
    {family!=="Bindings" && <small>Snapshot evidence · Fresh directed links · Up to 3 hops · Connections alone do not prove runtime use or effective authorization.</small>}
  </>;
}
