"use client";

import { useEffect, useState } from "react";
import { ArrowLeft, ArrowLeftRight, ArrowRight, Minus } from "lucide-react";
import { useAuthState } from "@/components/auth-provider";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-errors";
import type { GraphIncidentPage } from "@/lib/api-types";
import { graphEdgeEvidence } from "@/lib/graph-edge-evidence";
import { lineageNodeTypeForEntity } from "@/lib/graph-entity-mapping";
import { assetKindIcon } from "@/lib/asset-icon-registry";
import { graphAssetIdentity } from "@/lib/graph-asset-identity";
import { GraphSourceTag } from "@/components/graph-source-tag";
import { assetTone, pathTone } from "@/lib/attack-path-palette";
import { admitsAgentConnection } from "@/lib/graph-scope-evidence";
import { incidentNodeMatches } from "@/lib/graph-incident-scope";

type Props = {
  scanId: string; rootId: string; generation: string; label: string;
  onInspect: (id: string, label: string) => void;
  onClose: () => void;
};

export function GraphDirectConnections(props: Props) {
  const { session, loading } = useAuthState();
  return <section aria-label="Direct connections" className="min-w-0 px-4 py-3 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="min-w-0 font-semibold [overflow-wrap:anywhere]">{props.label} · Direct connections</h3>
      <button type="button" className="graph-page-action text-xs" onClick={props.onClose}>Back to overview</button>
    </div>
    {loading || !session ? <p role="status">Resolving access…</p> :
      <Pages key={JSON.stringify([session, props.scanId, props.generation, props.rootId])} {...props} />}
  </section>;
}

// Keep just one page of evidence in memory. Cursors are scoped to a single snapshot and direction.
function Pages(props: Props) {
  const [direction, setDirection] = useState<GraphIncidentPage["direction"]>("both");
  const [cursors, setCursors] = useState<string[]>([]);
  const [retry, setRetry] = useState(0);
  const cursor = cursors.at(-1);
  return <>
    <div className="my-3 flex flex-wrap items-center gap-2 text-xs">
      <select aria-label="Connection direction" className="rounded-md border border-outline bg-surface p-2" value={direction}
        onChange={event => { setDirection(event.target.value as GraphIncidentPage["direction"]); setCursors([]); }}>
        <option value="both">Both directions</option><option value="in">Incoming</option><option value="out">Outgoing</option>
      </select>
      <span className="text-ink-secondary">Page {cursors.length + 1} · 24 per page</span>
    </div>
    <Rows key={JSON.stringify([direction, cursor, retry])} {...props} direction={direction} cursor={cursor}
      previous={() => setCursors(cursors.slice(0, -1))} next={value => setCursors([...cursors, value])}
      retry={() => setRetry(n => n + 1)} />
  </>;
}

type PageProps = Props & {
  direction: GraphIncidentPage["direction"]; cursor: string | undefined;
  previous: () => void; next: (cursor: string) => void; retry: () => void;
};

function Rows({scanId, rootId, generation, direction, cursor, previous, next, retry, onInspect}: PageProps) {
  const [page, setPage] = useState<GraphIncidentPage>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    const stale = "Snapshot changed. Reload the graph to continue.";
    api.getGraphIncidentEdges(rootId, {scanId, direction, snapshotGeneration: generation, signal: controller.signal,
      ...(cursor ? {cursor} : {})}).then(value => {
      if (controller.signal.aborted) return;
      if (!value.found || value.scan_id !== scanId || value.snapshot_generation !== generation ||
        !incidentNodeMatches(value, rootId) || value.node?.id !== value.node_id || value.direction !== direction ||
        value.edges.length > 24 || value.edges.some(edge => direction === "in" ? edge.target !== value.node_id
          : direction === "out" ? edge.source !== value.node_id : edge.source !== value.node_id && edge.target !== value.node_id)) {
        setError(stale);
        return;
      }
      setPage(value);
    }).catch(reason => {
      if (!controller.signal.aborted) setError(reason instanceof ApiError && reason.status === 409 ? stale : "Direct connections unavailable.");
    });
    return () => controller.abort();
  }, [rootId, scanId, generation, direction, cursor]);
  if (error) return <p role="alert">{error} <button type="button" className="underline" onClick={retry}>Retry</button></p>;
  if (!page) return <p role="status">Loading direct connections…</p>;
  const nodes = new Map(page.nodes.map(node => [node.id, node]));
  if (page.node) nodes.set(page.node.id, page.node);
  const more = page.next_cursor;
  const edges = page.edges.filter(edge => admitsAgentConnection(edge, page.node_id));
  const incomplete = edges.length !== page.edges.length || edges.some(edge => !nodes.has(edge.source) || !nodes.has(edge.target))
    || page.completeness?.sampled || page.completeness?.missing_endpoint_count || (!more && !page.completeness?.complete);
  return <>
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <span role="status" className="text-ink-secondary">{edges.length} on this page · {incomplete ? "Partial evidence" : more ? "More available" : "Last page"}</span>
      <div className="flex gap-2">
        <button className="graph-page-action disabled:opacity-50" type="button" disabled={!cursor} onClick={previous}>Previous</button>
        <button className="graph-page-action disabled:opacity-50" type="button" disabled={!more || more === cursor} onClick={() => more && next(more)}>Next</button>
      </div>
    </div>
    <ul className="mt-2 max-h-[50dvh] divide-y divide-outline overflow-y-auto">
      {edges.map(edge => {
        const outgoing = edge.source === page.node_id;
        const id = outgoing ? edge.target : edge.source;
        const node = nodes.get(id);
        const kind = lineageNodeTypeForEntity(node?.entity_type ?? "");
        const identity = node && graphAssetIdentity(node);
        const Icon = assetKindIcon(identity?.kind ?? "unknown");
        const arrow = edge.direction === "bidirectional" ? "Both directions" : edge.direction !== "directed" ? "Direction unknown" : outgoing ? "Outgoing" : "Incoming";
        const Arrow = arrow === "Both directions" ? ArrowLeftRight : arrow === "Direction unknown" ? Minus : outgoing ? ArrowRight : ArrowLeft;
        return <li key={edge.id} className="flex items-center gap-3 py-2">
          <Arrow aria-label={arrow} role="img" className="h-4 w-4 shrink-0 text-ink-secondary" />
          <Icon aria-hidden="true" className={`h-5 w-5 shrink-0 ${pathTone[assetTone(kind, identity?.kind)]}`} />
          <div className="min-w-0 [overflow-wrap:anywhere]">
            <button type="button" className="text-left font-medium underline-offset-4 hover:underline" title={id}
              onClick={() => onInspect(id, node?.label || id)}>{node?.label || id}</button>
            <p className="text-xs text-ink-secondary">{identity?.label ?? "Unknown asset"} · {edge.relationship.replaceAll("_", " ")} · {graphEdgeEvidence(edge.evidence ?? {}).label}</p>
          </div>
          {identity?.source && <span className="ml-auto shrink-0"><GraphSourceTag identity={identity} compact /></span>}
        </li>;
      })}
    </ul>
  </>;
}
