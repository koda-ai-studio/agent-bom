import { Fragment, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, ChevronLeft, ChevronRight } from "lucide-react";
import { api, type GraphQueryResponse, type InventoryAssetsResponse } from "@/lib/api";
import { assetIcon } from "@/lib/asset-icon-registry";
import { accessPaths, type Family, relations, reviewStep } from "@/lib/access-investigation";
import s from "./access-investigation.module.css";

type Trace = ReturnType<typeof accessPaths> & { graph: GraphQueryResponse };
const text = (value: unknown) => typeof value === "string" ? value : "";

export function AccessTrace({ page, root, reverse, family, select }: {
  page: InventoryAssetsResponse; root: string; reverse: boolean; family: Family; select: (id: string) => void;
}) {
  const [result, setResult] = useState<Trace | null>();
  const [index, setIndex] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const direction = reverse ? "reverse" : "forward";
    api.queryGraph({
      scan_id: page.scan_id, snapshot_generation: page.snapshot_generation!, roots: [root], direction,
      max_nodes: 96, max_edges: 192, max_depth: 3, timeout_ms: 2500, relationship_types: relations[family],
      include_roots: true, traversable_only: true, include_attack_paths: false,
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
  const { nodes, paths, graph, limited } = result;
  const path = paths[index];
  const current = nodes.get(root)!;
  const analysis = graph.stats?.analysis_status?.effective_permissions;
  const partial = limited || graph.depth_limited || graph.truncated || graph.completeness?.complete === false || graph.completeness?.edges_truncated;
  const sequence = path ? [path[0]!.source, ...path.map(e => e.target)] : [root];
  const target = sequence.at(-1)!;
  const finding = path?.map(e => text(e.evidence?.finding_id)).find(Boolean);
  const query = new URLSearchParams({ scan: graph.scan_id, asset: target });
  return <>
    <div className={s.line}>
      <h2>{reverse ? "What reaches" : "What can be reached from"} {current.label}?</h2>
      {path && <div className={s.buttons}>
        <button disabled={!index} aria-label="Previous path" onClick={() => setIndex(index-1)}><ChevronLeft size={16}/></button>
        <span aria-live="polite">Path {index+1} of {paths.length}{partial ? "+" : ""}</span>
        <button disabled={index+1 >= paths.length} aria-label="Next path" onClick={() => setIndex(index+1)}><ChevronRight size={16}/></button>
      </div>}
    </div>
    {partial && <p role="status" className={s.warn}>Partial view · More paths may exist. Select an intermediate node to continue.</p>}
    {family === "Access" && analysis?.status !== "complete" && <p className={s.warn}>
      Permission analysis {analysis?.status?.replaceAll("_", " ") ?? "unavailable"}
      {analysis?.observed?.incomplete_principals ? ` · ${analysis.observed.incomplete_principals} incomplete principals` : ""}. Review source grants.
    </p>}
    <div className={s.flow}>
      {sequence.map((id, i) => {
        const node = nodes.get(id)!, a = node.attributes, edge = path?.[i];
        const Icon = assetIcon({ entityType: node.entity_type, attributes: a });
        const scope = [node.dimensions?.cloud_provider || text(a?.cloud_provider), text(a?.account_id), text(a?.region), node.dimensions?.environment].filter(Boolean);
        return <Fragment key={id}>
          <button className={s.node} aria-pressed={id===root} onClick={() => select(id)} title={id}>
            <Icon className="size-6" aria-hidden="true"/>
            <small>{(node.dimensions?.surface || node.entity_type).replaceAll("_"," ")}</small>
            <strong>{node.label}</strong>
            <span>{scope.join(" · ") || "Scope not recorded"}</span>
          </button>
          {edge && <div className={s.edge}>
            <strong>{edge.relationship.replaceAll("_"," ")}</strong>
            <ArrowRight size={18} aria-hidden="true"/>
            <small>{text(edge.evidence?.tier).replaceAll("_"," ") || "Unclassified"}</small>
          </div>}
        </Fragment>;
      })}
    </div>
    {path ? <>
      <div className={s.fix}>
        <div><strong>Review this path</strong><p>{reviewStep(path)} Rescan the same scope and check for alternative routes.</p></div>
        <Link href={`/findings?${query}`}>Target findings ↗</Link>
      </div>
      <details key={index}>
        <summary>Source evidence · {path.length} {path.length === 1 ? "link" : "links"}</summary>
        {path.map(e => <p key={e.id}>
          <code>{e.source} → {e.relationship} → {e.target}</code><br/>
          {[text(e.evidence?.source) || "Source unavailable", text(e.evidence?.action), text(e.evidence?.privilege),
            text(e.evidence?.decision), e.last_seen || "Time unknown", e.source_scan_id, e.id].filter(Boolean).join(" · ")}
        </p>)}
        {finding && <p>Linked finding · {finding}</p>}
      </details>
    </> : <p>No eligible {family.toLowerCase()} links in this direction. Switch direction or relationship type. Missing links cannot rule out access.</p>}
    <small>Snapshot evidence · Fresh directed links · Up to 3 hops · Connections alone do not prove runtime use or effective authorization.</small>
  </>;
}
