"use client";

import type { UnifiedGraphData } from "@/lib/graph-schema";
import { graphEdgeEvidence } from "@/lib/graph-edge-evidence";

/** Every recorded relationship in the scope, as rows: the table view of the agent canvas. */
export function GraphAgentRelationshipTable({ graph, onInspect }: { graph: UnifiedGraphData; onInspect: (id: string, label: string) => void }) {
  const labels = new Map(graph.nodes.map(node => [node.id, node.label]));
  const name = (id: string) => <button type="button" className="text-left font-medium text-foreground underline-offset-4 hover:underline" onClick={() => onInspect(id, labels.get(id) ?? id)}>{labels.get(id) ?? id}</button>;
  return <div className="max-h-[min(560px,calc(100dvh-320px))] overflow-y-auto px-4 py-2">
    <table aria-label="Recorded relationships" className="w-full text-left text-sm">
      <thead className="sticky top-0 bg-surface text-xs text-ink-secondary">
        <tr><th className="py-2 pr-3 font-medium">From</th><th className="py-2 pr-3 font-medium">Relationship</th><th className="py-2 pr-3 font-medium">To</th><th className="py-2 font-medium">Evidence</th></tr>
      </thead>
      <tbody className="divide-y divide-outline">{graph.edges.map(edge => <tr key={edge.id} data-recorded-edge={edge.id}>
        <td className="py-2 pr-3">{name(edge.source)}</td>
        <td className="py-2 pr-3 text-ink-secondary">{edge.direction === "bidirectional" ? "↔ " : edge.direction === "directed" ? "→ " : "— "}{edge.relationship.replaceAll("_", " ")}</td>
        <td className="py-2 pr-3">{name(edge.target)}</td>
        <td className="py-2 text-xs text-ink-secondary">{graphEdgeEvidence(edge.evidence ?? {}).label}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}
