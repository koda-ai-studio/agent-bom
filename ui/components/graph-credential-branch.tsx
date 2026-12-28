import { ChevronRight, ShieldAlert } from "lucide-react";
import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { credentialBranch } from "@/lib/graph-credential-branch";

export function CredentialBranchSummary({ nodes, edges, inspect }: {
  nodes: Node<LineageNodeData>[]; edges: Edge[]; inspect: (id: string) => void;
}) {
  if (nodes.length > 24) return null;
  const route = credentialBranch(nodes.filter(n => !n.hidden), edges);
  if (!route) return null;
  const [agent, server, credential, finding] = route.spine.map(id => nodes.find(n => n.id === id)?.data);
  if (!agent || !server || !credential || !finding) return null;
  return <section aria-label="Credential investigation" className="mb-2 rounded-xl border border-slate-400/30 bg-surface px-4 py-3">
    <div className="flex items-start gap-2">
      <ShieldAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-amber-500"/>
      <div className="min-w-0 flex-1">
        <h2 className="text-sm font-semibold text-foreground [overflow-wrap:anywhere]">{finding.label}</h2>
        <p className="mt-1 text-xs leading-5 text-ink-secondary [overflow-wrap:anywhere]">
          Review <strong>{server.label}</strong> in {agent.label}. Remove the {credential.label} reference if unnecessary, then rescan the same scope.
          A reference alone does not prove use.
        </p>
      </div>
      <button type="button" className="graph-page-action graph-action-compact shrink-0" onClick={() => inspect(route.spine[3]!)}>
        Inspect finding <ChevronRight aria-hidden className="size-3"/>
      </button>
    </div>
  </section>;
}
