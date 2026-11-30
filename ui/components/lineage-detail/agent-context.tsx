import { shortDate } from "./fields";
import type { AgentContext, AgentContextGroup, AgentContextReference } from "@/lib/graph-agent-context";

function itemMeta(item: AgentContextReference): string {
  return [
    [item.provider, item.service].filter(Boolean).join(" · "),
    [item.account_id, item.region].filter(Boolean).join(" · "),
    `${item.relationship.replaceAll("_", " ")} · ${item.evidence_kind.replaceAll("_", " ")} · ${item.source}`,
  ].filter(Boolean).join(" — ");
}

function ContextGroup({ label, group }: { label: string; group: AgentContextGroup | undefined }) {
  const items = group?.items ?? [];
  return <section className="space-y-1" aria-label={label}>
    <h4 className="text-[11px] font-semibold uppercase tracking-wide text-ink-tertiary">{label}</h4>
    {!items.length ? <p className="text-xs text-ink-secondary">{group?.recorded_count ? "Recorded links are unavailable in this view" : "Not recorded in this evidence"}</p> : <ul className="divide-y divide-outline">
      {items.map((item, index) => <li key={`${item.node_id}:${index}`} className="py-1.5 text-xs">
        <p className="break-words font-medium text-foreground">{item.label}</p>
        <p className="break-words text-ink-secondary">{itemMeta(item)}</p>
        {item.last_seen && <p className="text-ink-tertiary">Observed {shortDate(item.last_seen)}</p>}
      </li>)}
    </ul>}
    {group?.truncated && <p className="text-xs text-ink-secondary">Showing {items.length} of {group.recorded_count} recorded links.</p>}
  </section>;
}

export function AgentContextDetails({ context }: { context: AgentContext | undefined }) {
  return <div className="space-y-3" aria-label="Agent execution and model context">
    <ContextGroup label="Platform association" group={context?.platforms} />
    <ContextGroup label="Execution host" group={context?.execution} />
    <ContextGroup label="Model links" group={context?.models} />
    <ContextGroup label="Environment membership" group={context?.membership} />
    <p className="text-[11px] leading-4 text-ink-tertiary">
      {context?.basis === "snapshot" ? "Direct relationships retained in this snapshot." : "Direct relationships in the loaded graph; additional evidence may be outside this view."}{" "}
      Membership does not establish where an agent executes, a host association does not prove runtime execution, and a model link alone does not verify an endpoint, publisher or invocation.
    </p>
  </div>;
}
