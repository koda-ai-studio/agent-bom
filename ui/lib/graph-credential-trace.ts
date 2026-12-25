import { sourceScans, type ScanScope } from "./graph-scan-scope";
import type { UnifiedEdge, UnifiedGraphData, UnifiedNode } from "./graph-schema";

type Snapshot = Pick<UnifiedGraphData, "nodes" | "edges"> & ScanScope;
const RULE = "AGENT_REACHES_PRIVILEGED";

type Reference = {
  id: string;
  key: string;
  server: UnifiedNode;
  tools: string[];
  issues: string[];
};

export type CredentialTrace = {
  agent: UnifiedNode;
  finding: UnifiedNode;
  findingId: string;
  scan: string;
  total: number;
  paths: Reference[];
};

function keyName(node: UnifiedNode, server: string): string | null {
  // Only the environment variable name is displayable. A label or value is not a fallback.
  const ids = node.attributes?.source_ids;
  if (!ids || typeof ids !== "object" || !("server_id" in ids) || ids.server_id !== server || !("env_key" in ids)) return null;
  const name = ids.env_key;
  return typeof name === "string" && /^[A-Za-z_][A-Za-z0-9_]{0,254}$/.test(name) ? name : null;
}

/** Join only the selected agent's direct, static references to its own modeled assessment.
 * The displayed projection may hide credentials, so use the original bounded query. */
export function credentialTrace(graph: Snapshot, root: string): CredentialTrace | null {
  const nodes = new Map(graph.nodes.map(n => [n.id, n]));
  const agent = nodes.get(root);
  if (!graph.scan_id || agent?.entity_type !== "agent" || agent.status !== "active" || nodes.size !== graph.nodes.length) return null;
  const findings = graph.nodes.filter(n => n.entity_type === "misconfiguration" && n.status === "active" && n.attributes?.rule_id === RULE
    && n.attributes.owner_node_id === root && n.attributes.assessment_basis === "graph_topology"
    && n.attributes.runtime_reachability_verified === false);
  const finding = findings[0];
  const findingId = finding?.attributes?.finding_id;
  const refs = finding?.attributes?.credential_node_ids;
  if (findings.length !== 1 || !finding || typeof findingId !== "string" || !findingId || !Array.isArray(refs)
    || !refs.every(id => typeof id === "string" && id.length > 0)) return null;
  const scans = sourceScans(graph);
  // A credential and its owner must be attested by the same assessment,
  // even if a second scan contains identically named servers and keys.
  const ownerScans = new Set(graph.edges.filter(e => e.source === root && e.target === finding.id
    && e.relationship === "vulnerable_to" && e.evidence?.finding_id === findingId
    && scans.has(e.source_scan_id ?? "")).map(e => e.source_scan_id));
  if (ownerScans.size !== 1) return null;
  const expected = new Set<string>(refs);
  const associated = new Set<string>();
  const outgoing = new Map<string, UnifiedEdge[]>();
  for (const edge of graph.edges) {
    if (edge.direction !== "directed" || !edge.traversable || !ownerScans.has(edge.source_scan_id)) continue;
    const evidence = edge.evidence;
    if (evidence?.freshness && evidence.freshness !== "fresh") continue;
    const owners = evidence?.configured_by;
    if (owners != null && (!Array.isArray(owners) || !owners.includes(root))) continue;
    if (edge.relationship === "vulnerable_to" && edge.target === finding.id && evidence?.tier === "derived"
      && evidence.rule_id === RULE && evidence.finding_id === findingId && evidence.owner_node_id === root
      && evidence.runtime_reachability_verified === false) associated.add(edge.source);
    const list = outgoing.get(edge.source) ?? [];
    list.push(edge);
    outgoing.set(edge.source, list);
  }
  if (!associated.has(root)) return null;
  const servers = new Set((outgoing.get(root) ?? []).filter(e => e.relationship === "uses"
    && e.evidence?.tier === "static_scan").map(e => e.target));
  const paths = new Map<string, Reference>();
  for (const id of servers) {
    const server = nodes.get(id);
    if (server?.status !== "active" || !["server", "mcp_server"].includes(server.entity_type)) continue;
    const tools: string[] = [], issues: string[] = [];
    const seen = new Set<string>();
    for (const edge of outgoing.get(id) ?? []) {
      const target = nodes.get(edge.target);
      if (target?.status !== "active") continue;
      if (edge.relationship === "provides_tool" && target.entity_type === "tool" && edge.evidence?.tier === "static_scan"
        && !seen.has(target.id)) {
        tools.push(target.label);
        seen.add(target.id);
      }
      if (edge.relationship === "vulnerable_to" && target.entity_type === "misconfiguration" && !seen.has(target.id)) {
        issues.push(target.label);
        seen.add(target.id);
      }
      if (edge.relationship !== "exposes_cred" || edge.evidence?.tier !== "static_scan"
        || target.entity_type !== "credential" || !expected.has(target.id) || !associated.has(target.id)) continue;
      const key = keyName(target, id);
      if (key) paths.set(target.id, { id: target.id, key, server, tools, issues });
    }
  }
  if (!paths.size) return null;
  const ordered = [...paths.values()].sort((a, b) => a.server.label.localeCompare(b.server.label)
    || a.key.localeCompare(b.key) || a.id.localeCompare(b.id));
  return { agent, finding, findingId, scan: graph.scan_id, total: expected.size, paths: ordered };
}
