import { useMemo, useState } from "react";
import { ChevronRight, ShieldAlert } from "lucide-react";
import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { credentialBranch } from "@/lib/graph-credential-branch";

type Card = Node<LineageNodeData>;

export function useCredentialFocus(nodes: Card[], edges: Edge[], scope: string, active: boolean, selected: string | null, selectedEdge?: string) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const focus = useMemo(() => {
    if (!active || nodes.length > 24 || nodes.some(n => n.hidden)) return;
    const route = credentialBranch(nodes, edges);
    if (!route) return;
    const [agent, , , finding] = route.spine;
    const extras = new Set(nodes.filter(n => n.data.nodeType === "server" && !route.linked.has(n.id)
      && edges.every(e => e.target !== n.id && (e.source !== n.id || e.data?.relationship === "depends_on"))).map(n => n.id));
    const visible = nodes.filter(n => !extras.has(n.id));
    const links = edges.filter(e => !extras.has(e.source) && !(e.source === agent && e.target === finding
      && e.data?.relationship === "exposed_to" && e.data.evidenceMode === "inferred"));
    // Never strand a package, suppress an observation or change the underlying inventory.
    if (!credentialBranch(visible, links)) return;
    return { route, visible, links, extras, key: JSON.stringify([scope, route.spine]) };
  }, [nodes, edges, scope, active]);
  if (!focus) return;
  const all = expanded === focus.key || !!(selected && focus.extras.has(selected))
    || !!(selectedEdge && !focus.links.some(e => e.id === selectedEdge));
  return { route: focus.route, nodes: all ? nodes : focus.visible, edges: all ? edges : focus.links,
    total: nodes.length, links: edges.length, all, canToggle: edges.length !== focus.links.length,
    toggle: () => setExpanded(all ? null : focus.key) };
}

export function CredentialBranchSummary({ focus, inspect, reset }: {
  focus: NonNullable<ReturnType<typeof useCredentialFocus>>; inspect: (id: string) => void; reset: () => void;
}) {
  const { route, nodes } = focus;
  const [agent, server, credential, finding] = route.spine.map(id => nodes.find(n => n.id === id)?.data);
  if (!agent || !server || !credential || !finding) return null;
  return <section aria-label="Credential investigation" className="mb-1 px-2 py-1">
    <div className="flex flex-wrap items-center gap-3">
      <ShieldAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-amber-500"/>
      <details className="group min-w-[16rem] flex-1">
        <summary className="flex cursor-pointer list-none items-center gap-2">
        <h2 className="text-sm font-semibold text-foreground [overflow-wrap:anywhere]">{finding.label}</h2>
          <ChevronRight aria-hidden className="size-4 shrink-0 transition-transform group-open:rotate-90"/>
        </summary>
        <p className="mt-1 text-xs leading-5 text-ink-secondary [overflow-wrap:anywhere]">
          Review <strong>{server.label}</strong> in {agent.label}. Remove the {credential.label} reference if unnecessary, then rescan the same scope.
          A reference alone does not prove use.
        </p>
      </details>
      <div className="flex shrink-0 items-center gap-3">
      <button type="button" className="graph-page-action graph-action-compact shrink-0" onClick={() => inspect(route.spine[3]!)}>
        Inspect finding <ChevronRight aria-hidden className="size-3"/>
      </button>
      {focus.canToggle && <button type="button" className="text-xs font-medium text-ink-secondary underline underline-offset-2" aria-expanded={focus.all}
        onClick={() => { reset(); focus.toggle(); }}>
        {focus.all ? "Focus on credential" : `Show all ${focus.total} nodes · ${focus.links} links`}
      </button>}
      </div>
    </div>
  </section>;
}
