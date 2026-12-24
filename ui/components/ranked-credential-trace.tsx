"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { KeyRound } from "lucide-react";
import { api } from "@/lib/api";
import { isStaticDemo } from "@/lib/static-demo";
import type { AttackPath, UnifiedGraphData } from "@/lib/graph-schema";
import { credentialTrace, type CredentialTrace } from "@/lib/graph-credential-trace";
import { GraphCredentialTrace } from "./graph-credential-trace";

type Snapshot = Pick<UnifiedGraphData, "scan_id" | "tenant_id" | "snapshot_generation" | "nodes">;
type Props = {
  graph: Snapshot | null;
  path: Pick<AttackPath, "hops" | "edges" | "suppressed">;
  scanId: string;
  children: ReactNode;
};

// Compact path pages omit the owner's separate assessment edge. Path metadata
// can offer an investigation, but cannot authorize a remediation by itself.
export function RankedCredentialTrace({ graph, path, scanId, children }: Props) {
  const canvas = <div className="space-y-2">{children}</div>;
  if (path.suppressed || !scanId || graph?.scan_id !== scanId || !graph.tenant_id || !graph.snapshot_generation || isStaticDemo()
    || path.hops.length !== 4 || path.edges.length !== 3 || path.edges[0] !== "uses"
    || path.edges[1] !== "exposes_cred" || path.edges[2] !== "vulnerable_to") return canvas;
  const finding = graph.nodes.find(n => n.id === path.hops[3]);
  const attrs = finding?.attributes;
  if (finding?.entity_type !== "misconfiguration" || finding.status !== "active"
    || attrs?.assessment_basis !== "graph_topology" || attrs.runtime_reachability_verified !== false
    || attrs.rule_id !== "AGENT_REACHES_PRIVILEGED" || attrs.owner_node_id !== path.hops[0]
    || typeof attrs.finding_id !== "string" || !attrs.finding_id) return canvas;
  return <Investigation key={JSON.stringify([graph.tenant_id, scanId, graph.snapshot_generation, path.hops, attrs.finding_id])}
    tenant={graph.tenant_id} scanId={scanId} generation={graph.snapshot_generation} hops={path.hops} findingId={attrs.finding_id}>
    {children}
  </Investigation>;
}

function Investigation({ tenant, scanId, generation, hops, findingId, children }: {
  tenant: string; scanId: string; generation: string; hops: string[]; findingId: string; children: ReactNode;
}) {
  const request = useRef<AbortController | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const [result, setResult] = useState<{ trace: CredentialTrace; partial: boolean }>();
  const [state, setState] = useState<"idle" | "loading" | "open" | "error">("idle");
  useEffect(() => () => request.current?.abort(), []);

  async function inspect() {
    if (result) return setState("open");
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setState("loading");
    try {
      const graph = await api.queryGraph({
        roots: hops, scan_id: scanId, snapshot_generation: generation, direction: "forward",
        max_depth: 3, max_nodes: 64, max_edges: 128, timeout_ms: 2500, include_roots: true,
        relationship_types: ["uses", "exposes_cred", "vulnerable_to", "provides_tool"],
        traversable_only: true, include_attack_paths: false,
      }, { signal: controller.signal });
      if (controller.signal.aborted) return;
      const trace = graph.tenant_id === tenant && graph.scan_id === scanId && graph.snapshot_generation === generation
        ? credentialTrace(graph, hops[0]!) : null;
      if (!trace || trace.finding.id !== hops[3] || trace.findingId !== findingId
        || !trace.paths.some(p => p.id === hops[2] && p.server.id === hops[1])) return setState("error");
      const coverage = graph.completeness;
      setResult({ trace, partial: Boolean(graph.truncated || coverage?.complete === false || coverage?.truncated || coverage?.edges_truncated) });
      setState("open");
    } catch {
      if (!controller.signal.aborted) setState("error");
    } finally {
      request.current = null;
    }
  }

  return <>
    {state === "open" && result && <GraphCredentialTrace {...result} scope="Ranked path" initialId={hops[2]!}
      onClose={() => { setState("idle"); requestAnimationFrame(() => trigger.current?.focus()); }} />}
    <div hidden={state === "open"} className="space-y-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-secondary">
        <button type="button" ref={trigger} disabled={state === "loading"} onClick={inspect}
          className="graph-page-action inline-flex items-center gap-2">
          <KeyRound aria-hidden size={16} />{state === "loading" ? "Checking relationships…" : "Trace credential exposure"}
        </button>
        {state === "error" ? <span role="alert">Could not verify this path in the selected snapshot. Retry or inspect the graph below.</span>
          : <span>Review the configuration and how to reduce access</span>}
      </div>
      {children}
    </div>
  </>;
}
