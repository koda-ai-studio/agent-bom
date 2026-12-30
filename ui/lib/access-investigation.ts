import { roleBindings } from "./access-bindings";
import { contradictsAccess } from "./access-receipts";
import { sourceScans } from "./graph-scan-scope";
import type { GraphQueryResponse } from "@/lib/api";
import type { UnifiedEdge } from "@/lib/graph-schema";

export const relations = {
  Access: ["assumes", "member_of", "inherits", "can_access", "has_permission", "authenticates_as", "attached", "delegated_to", "scoped_to"],
  Bindings: ["role_binding"],
  Configuration: ["member_of", "uses", "provides_tool", "exposes_cred", "hosted_on", "depends_on", "part_of", "runs", "configures", "stores", "serves_model"],
};
export type Family = keyof typeof relations;
export type TraceGraph = Pick<GraphQueryResponse,"nodes" | "edges" | "scan_id" | "tenant_id" | "created_at" | "stats">
  & Partial<Pick<GraphQueryResponse,"projection_source_scan_ids" | "snapshot_generation" | "truncated" | "depth_limited" | "completeness">>;

function supportsGrant(row: unknown) {
  if (!row || typeof row !== "object" || Array.isArray(row)) return false;
  const { decision, action, binding_ids: ids } = row as Record<string,unknown>;
  if (decision !== undefined) return decision === "allow";
  return typeof action === "string" && !!action.trim() && Array.isArray(ids) && ids.length > 0
    && ids.every(id => typeof id === "string" && id.trim());
}

function eligible(e: UnifiedEdge, at: number) {
  const proof = e.evidence;
  // Effective-permission summaries reference the same grants via source_edge_ids.
  // Traversing them as independent links would invent a second route.
  if (proof?.permission_derivation || (e.relationship==="has_permission" && proof?.tier==="derived")) return false;
  if (proof?.freshness !== "fresh" || contradictsAccess(proof)) return false;
  if ("decision" in proof && String(proof.decision).trim().toLowerCase() !== "allow") return false;
  const rows = proof.authorization_decisions;
  if (rows !== undefined && (!Array.isArray(rows) || !rows.length || !rows.every(supportsGrant))) return false;
  return (e.valid_from == null || Date.parse(e.valid_from) <= at) && (e.valid_to == null || Date.parse(e.valid_to) > at);
}

// Ambiguous identifiers cannot safely support an evidence join.
function unique<T extends {id: string}>(rows: T[]) {
  const seen = new Map<string,T>();
  const duplicates = new Set<string>();
  for (const row of rows) {
    if (!row.id || seen.has(row.id)) duplicates.add(row.id);
    seen.set(row.id,row);
  }
  for (const id of duplicates) seen.delete(id);
  return [...seen.values()];
}

// Paths are already ordered from source to target, even on reverse walks.
// A server can reference a key without every client configuring it.
function attributedCredentials(path: UnifiedEdge[], nodes: ReadonlyMap<string, { entity_type: string }>) {
  for (let i = 0; i < path.length; i++) {
    const edge = path[i]!;
    if (edge.relationship !== "exposes_cred") continue;
    const owners = edge.evidence?.configured_by;
    for (let j = 0; j <= i; j++) {
      const source = path[j]!.source;
      if (nodes.get(source)?.entity_type !== "agent") continue;
      if (!Array.isArray(owners) || !owners.every(id => typeof id === "string" && id.trim()) || !owners.includes(source)) return false;
    }
  }
  return true;
}

// Keep alternative paths to the same endpoint. A global visited set would hide
// the second grant an operator needs to review after revoking the first.
export function accessPaths(graph: TraceGraph, root: string, reverse: boolean, family: Family, at: number) {
  const nodes = new Map(unique(graph.nodes).filter(n => n.status === "active" || n.status === "vulnerable").map(n => [n.id, n]));
  const scans = sourceScans(graph);
  const adjacent = new Map<string, UnifiedEdge[]>();
  const paths: UnifiedEdge[][] = [];
  const from = reverse ? "target" : "source", to = reverse ? "source" : "target";
  let limited = false;
  let crossScan = false;
  let unverified = 0;
  let unassignedReference = false;
  for (const e of unique(graph.edges)) {
    if (!relations[family].includes(e.relationship) || !nodes.has(e.source) || !nodes.has(e.target)
      || !scans.has(e.source_scan_id ?? "") || e.direction !== "directed" || (family==="Bindings" ? !roleBindings(e).length : !e.traversable) || e.activity_id === 3
      || !eligible(e, at)) continue;
    // A role lives in an account. That relationship is inventory context,
    // unlike membership in a group that can convey permissions.
    if (e.relationship === "member_of" && (nodes.get(e.target)?.entity_type === "account") !== (family === "Configuration")) continue;
    // Historical inventories expanded broad labels into every resource.
    // Retain the snapshot but never follow these links as resource grants.
    if (e.relationship === "can_access" && e.evidence?.source === "cloud-inventory"
        && ["admin_privilege","write_privilege"].includes(String(e.evidence.basis))) {
      unverified++;
      continue;
    }
    const list = adjacent.get(e[from]) ?? [];
    list.push(e);
    adjacent.set(e[from], list);
  }
  for (const list of adjacent.values()) list.sort((a,b) => a.id.localeCompare(b.id));
  // Reserve space for direct links in both directions before expanding
  // alternate routes. A dense first branch must not hide another principal.
  const depth = family === "Bindings" ? 1 : 3;
  const queue: {id:string; visited:string[]; path:UnifiedEdge[]}[] = [{id:root,visited:[root],path:[]}];
  expand: for (const {id, visited, path} of queue) {
    for (const e of adjacent.get(id) ?? []) {
      if (visited.includes(e[to])) continue;
      if (path.length && path[0]!.source_scan_id !== e.source_scan_id) {
        crossScan = true;
        continue;
      }
      const next = reverse ? [e, ...path] : [...path, e];
      if (family === "Configuration" && !attributedCredentials(next, nodes)) {
        unassignedReference = true;
        continue;
      }
      if (paths.length >= 256) { limited = true; break expand; }
      paths.push(next);
      if (next.length < depth) queue.push({id:e[to], visited:[...visited,e[to]], path:next});
    }
  }
  paths.sort((a,b) => b.length - a.length);
  return { nodes, paths, limited, crossScan, unverified, unassignedReference };
}

export function reviewStep(path: UnifiedEdge[]) {
  const has = (verb: string) => path.some(e => e.relationship === verb);
  if (has("role_binding")) {
    const azure = roleBindings(path[0]!)[0]?.provider === "azure";
    return azure
      ? "Open Access control (IAM) at the recorded scope. Check role actions, conditions and deny assignments. Replace an unnecessary broad role with a narrower assignment."
      : "Open the IAM policy at the recorded scope. Check the member, conditions, deny policies and principal access boundaries. Narrow the role or remove the unused member binding.";
  }
  if (has("exposes_cred")) return "Check whether this server needs the key. Remove unused bindings and rotate the credential if exposure is confirmed.";
  if (path.some(e => e.relationship==="assumes" && e.evidence?.reason==="ec2_instance_profile"))
    return "Verify the EC2 instance profile and its IAM role. Compare required workload actions with the role policies before narrowing the grant. Membership does not prove role use.";
  if (has("attached")) return "Check the attached policy, resource scope, boundaries and denies. Remove unused actions after confirming which workloads share this policy.";
  if (has("assumes")) return "Verify the role trust policy for this caller. Restrict who can assume the role and narrow its resource grants.";
  if (has("member_of")) return "Verify group membership and remove unnecessary access at the membership or group policy.";
  if (has("depends_on")) return "Verify the dependency and version in the build manifest. Remove unused dependencies and rebuild.";
  if (has("hosted_on")) return "Check the workload identity and restrict the host permissions inherited by this workload.";
  return path.some(e => relations.Access.includes(e.relationship))
    ? "Review the originating grant, conditions and explicit denies. Limit the principal to required actions on this resource."
    : "Verify the binding in the deployment configuration. Remove unused links and redeploy.";
}
