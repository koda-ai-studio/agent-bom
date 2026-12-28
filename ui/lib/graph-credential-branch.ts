import type { Edge, Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";

type Card = Node<LineageNodeData>;
type Point = { x: number; y: number };

/** A reading order only. Never promote a configuration link to a verified path. */
export function credentialBranch(nodes: Card[], edges: Edge[]) {
  if (nodes.length > 24 || edges.length > 80 || nodes.some(n => !["agent", "server", "package", "credential", "misconfiguration", "vulnerability"].includes(n.data.nodeType))) return;
  const byId = new Map(nodes.map(n => [n.id, n]));
  const agents = nodes.filter(n => n.data.nodeType === "agent");
  const client = agents[0];
  if (!client || agents.length !== 1) return;
  const outgoing = (id: string, ...kinds: string[]) => edges.filter(e => e.source === id && !e.hidden && !e.data?.aggregate
    && !e.data?.displayOnly && e.data?.direction !== "undirected" && kinds.includes(String(e.data?.relationship)));
  const uses = outgoing(client.id, "uses").filter(e => byId.get(e.target)?.data.nodeType === "server");
  const linked = new Set(uses.map(e => e.target));
  const routes = uses.flatMap(use => outgoing(use.target, "uses_credential", "exposes_cred")
    .filter(key => byId.get(key.target)?.data.nodeType === "credential")
    .flatMap(key => outgoing(key.target, "exposed_to").filter(issue =>
      ["vulnerability", "misconfiguration"].includes(byId.get(issue.target)?.data.nodeType ?? ""))
      .map(issue => ({ use, key, issue }))));
  const route = routes[0];
  if (!route || routes.length !== 1) return;
  const { use, key, issue } = route;
  const spine = [client.id, use.target, key.target, issue.target] as const;
  const steps = new Map([[use.id, "Uses"], [key.id, "References"], [issue.id, issue.data?.evidenceMode === "inferred" ? "Modeled" : "Finding"]]);
  const servers = nodes.filter(n => n.data.nodeType === "server");
  if (servers.length > 6) return;
  const packages = (id: string) => outgoing(id, "depends_on").map(e => e.target).filter(p => byId.get(p)?.data.nodeType === "package");
  const focused = servers.every(n => linked.has(n.id)) && servers.length <= 3;
  if (focused) for (const edge of edges) {
    if (edge.data?.relationship === "depends_on") steps.set(edge.id, "Depends on");
    if (edge.data?.relationship === "uses") steps.set(edge.id, "Uses");
  }
  const rows = placeBranches(nodes, servers, packages, linked, spine, focused);
  if (!rows || rows.size !== nodes.length) return;
  return { steps, linked, spine, arrange(positions: Map<string, Point>) {
    for (const [id, point] of rows) positions.set(id, { ...point });
  }};
}

function placeBranches(nodes: Card[], servers: Card[], packages: (id: string) => string[], linked: Set<string>,
  spine: readonly [string, string, string, string], focused: boolean) {
  const [agent, server, credential, finding] = spine;
  const related = new Set(packages(server));
  const order = (id: string) => id === server ? 0 : packages(id).some(p => related.has(p)) ? 1 : linked.has(id) ? 2 : 3;
  servers.sort((a, b) => order(a.id) - order(b.id) || a.id.localeCompare(b.id));
  const rows = new Map<string, Point>(spine.map((id, i) => [id, { x: i * 400, y: 0 }]));
  servers.forEach((n, i) => rows.set(n.id, { x: 400, y: focused ? i * 245 : i === 0 ? 0 : i === 1 ? -205 : (i - 1) * 205 }));
  const deps = nodes.filter(n => n.data.nodeType === "package").map(n => ({
    id: n.id, parents: servers.filter(s => packages(s.id).includes(n.id)).map(s => rows.get(s.id)!.y),
  }));
  if (deps.some(d => !d.parents.length)) return;
  // Fan siblings around their parent. Put each package at the end of its own branch.
  if (focused && servers.length === 2 && deps.length === 2 && deps.every(d => d.parents.length === 1) && related.size === 1) {
    rows.set(agent, { x: 0, y: 25 });
    rows.set(server, { x: 365, y: -90 });
    rows.set(servers[1]!.id, { x: 365, y: 170 });
    rows.set(credential, { x: 730, y: -5 });
    rows.set(finding, { x: 1095, y: -5 });
    for (const d of deps) rows.set(d.id, { x: 730, y: related.has(d.id) ? -218 : 170 });
    return rows;
  }
  const avg = (a: number[]) => a.reduce((s, y) => s + y, 0) / a.length;
  let last = -Infinity;
  for (const dep of deps.sort((a,b) => avg(a.parents) - avg(b.parents) || a.id.localeCompare(b.id))) {
    const ideal = avg(dep.parents);
    last = Math.max(last + 205, ideal <= 0 ? Math.min(-205, ideal) : ideal);
    if (Math.abs(last) < 205) last = 205;
    rows.set(dep.id, { x: !focused && last < 0 ? 1100 : 800, y: last });
  }
  return rows;
}
