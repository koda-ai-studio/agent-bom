import type { UnifiedGraphData } from "@/lib/graph-schema";

type Box = { id: string; x: number; y: number; width: number; height: number };
export type RecordedBoundary = Box & { label: string; kind: string; members: string[]; contextMembers: string[] };

const plurals: Record<string, string> = {
  org: "organizations", organization: "organizations", provider: "providers", account: "accounts",
  environment: "environments", cluster: "clusters", namespace: "namespaces", fleet: "fleets",
};
const SCOPES = new Set(Object.keys(plurals));
type Graph = Pick<UnifiedGraphData, "nodes" | "edges">;

/** Display associations only: shared normalized entities do not establish exclusive physical placement. */
function scopeIndex(graph: Graph) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const children = new Map<string, Set<string>>(), parents = new Map<string, Set<string>>();
  for (const edge of graph.edges) {
    const source = nodes.get(edge.source), target = nodes.get(edge.target);
    if (!source || !target) continue;
    const membership = edge.relationship === "part_of" && SCOPES.has(target.entity_type);
    const localUse = edge.relationship === "uses" && source.entity_type === "agent" && target.attributes.transport === "stdio";
    const owned = edge.relationship === "owns" && ["org", "organization", "account"].includes(source.entity_type);
    const stored = edge.relationship === "stores" && source.entity_type === "cloud_resource" && target.entity_type === "data_store";
    const image = ["runs", "depends_on"].includes(edge.relationship)
      && source.entity_type === "container" && target.entity_type === "container";
    const component = edge.relationship === "depends_on" && target.entity_type === "package";
    const capability = ["provides_tool", "exposes_cred"].includes(edge.relationship) && source.entity_type === "server";
    if (!["hosts", "hosted_on", "contains"].includes(edge.relationship)
      && !owned && !stored && !image && !membership && !localUse && !component && !capability) continue;
    const [parent, child] = membership || edge.relationship === "hosted_on" ? [edge.target, edge.source] : [edge.source, edge.target];
    if (!children.has(parent)) children.set(parent, new Set());
    if (!parents.has(child)) parents.set(child, new Set());
    children.get(parent)!.add(child); parents.get(child)!.add(parent);
  }
  // Match drop_fallback_provider_parents without removing evidence from the graph.
  for (const [child, owners] of parents) {
    if (owners.size < 2 || ![...owners].some(id => nodes.get(id)!.entity_type !== "provider")) continue;
    for (const owner of owners) {
      if (nodes.get(owner)!.entity_type !== "provider") continue;
      owners.delete(owner);
      children.get(owner)!.delete(child);
    }
  }
  return { nodes, children, parents };
}

export function recordedBoundaries(graph: Graph, visible: Box[]): RecordedBoundary[] {
  const { children, parents } = scopeIndex(graph);
  const scopes = graph.nodes.filter(node => SCOPES.has(node.entity_type)).map(node => {
    const descendants = new Set<string>(), queue = [...(children.get(node.id) ?? [])];
    for (let i = 0; i < queue.length; i++) {
      const id = queue[i]!;
      if (id === node.id || descendants.has(id)) continue;
      descendants.add(id); queue.push(...(children.get(id) ?? []));
    }
    const context = new Set([...descendants].filter(id => [...(parents.get(id) ?? [])].some(parent => parent !== node.id && !descendants.has(parent))));
    const pending = [...context];
    for (let i = 0; i < pending.length; i++) for (const child of children.get(pending[i]!) ?? []) {
      if (!context.has(child)) { context.add(child); pending.push(child); }
    }
    return { node, descendants, context, boxes: visible.filter(box => descendants.has(box.id)), labels: [node.label], tail: descendants };
  }).filter(scope => scope.boxes.length).sort((a, b) => b.descendants.size - a.descendants.size || a.node.id.localeCompare(b.node.id));
  const collapsed: typeof scopes = [];
  for (const scope of scopes) {
    const ancestor = collapsed.find(other => other.tail.has(scope.node.id) && !scope.descendants.has(other.node.id)
      && other.boxes.length === scope.boxes.length && other.boxes.every(box => scope.boxes.some(member => member.id === box.id)));
    if (ancestor) {
      ancestor.labels.push(scope.node.label);
      ancestor.tail = scope.descendants;
    }
    else collapsed.push(scope);
  }
  return collapsed.map(scope => {
    const nested = collapsed.filter(other => other !== scope && scope.descendants.has(other.node.id)).length;
    const side = 24 + nested * 12, top = 34 + nested * 32;
    const x = Math.min(...scope.boxes.map(box => box.x)) - side;
    const y = Math.min(...scope.boxes.map(box => box.y)) - top;
    const frame = {id: scope.node.id, label: scope.labels.join(" › "), kind: scope.node.entity_type,
      members: scope.boxes.map(box => box.id), contextMembers: scope.boxes.filter(box => scope.context.has(box.id)).map(box => box.id), x, y,
      width: Math.max(...scope.boxes.map(box => box.x + box.width)) + side - x,
      height: Math.max(...scope.boxes.map(box => box.y + box.height)) + side - y};
    return frame;
  });
}

/** Follow recorded parents only. A shared package may lead to several independent accounts. */
function ancestors(id: string, parents: Map<string, Set<string>>) {
  const seen = new Set(parents.get(id));
  for (const current of seen) {
    for (const parent of parents.get(current) ?? []) seen.add(parent);
  }
  return seen;
}

/** Show the common recorded chain, then summarize parallel scopes without implying a path between them. */
export function scopeBreadcrumb(graph: Graph, ids: string[]): string | null {
  const { nodes, parents, children } = scopeIndex(graph);
  const coverage = new Map<string, number>();
  for (const id of new Set(ids)) {
    for (const parent of ancestors(id, parents)) {
      coverage.set(parent, (coverage.get(parent) ?? 0) + 1);
    }
  }
  // Walk the relevant subgraph outside-in. Drain intermediate non-scope nodes before
  // comparing siblings, even when providers also point directly at nested accounts.
  const pending = new Map<string, number>();
  const ready = new Set<string>();
  const scopes = new Set<string>();
  for (const id of coverage.keys()) {
    const count = parents.get(id)?.size ?? 0;
    pending.set(id, count);
    if (!count) ready.add(id);
  }
  function advance(id: string) {
    pending.delete(id);
    for (const child of children.get(id) ?? []) {
      const count = pending.get(child);
      if (!count) continue;
      pending.set(child, count - 1);
      if (count === 1) ready.add(child);
    }
  }
  const labels: string[] = [];
  let previous: number | undefined;
  while (pending.size) {
    for (const id of ready) {
      if (SCOPES.has(nodes.get(id)!.entity_type)) scopes.add(id);
      else advance(id);
    }
    ready.clear();
    if (!scopes.size) {
      if ([...pending.keys()].some(id => SCOPES.has(nodes.get(id)!.entity_type))) return "Conflicting scope hierarchy";
      break;
    }
    if (scopes.size > 1) {
      const kinds = new Set([...scopes].map(id => plurals[nodes.get(id)!.entity_type]));
      labels.push(`${scopes.size} ${kinds.size === 1 ? [...kinds][0] : "scopes"}`);
      break;
    }
    const [root] = scopes;
    if (!root || (previous !== undefined && coverage.get(root) !== previous)) break;
    labels.push(nodes.get(root)!.label);
    previous = coverage.get(root);
    scopes.clear();
    advance(root);
  }
  return labels.length ? labels.join(" › ") : null;
}
