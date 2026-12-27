
import { issueSeverity } from "@/lib/graph-issue-severity";
import { hostReading } from "@/lib/graph-host-reading";
import { MarkerType, type Edge, type Node } from "@xyflow/react";
import type { LineageNodeData } from "@/components/lineage-nodes";
import type { UnifiedGraphData } from "@/lib/graph-schema";
import type { AttackPathGraphModel } from "@/lib/attack-path-graph-model";
import { layoutAttackPathGraph } from "@/lib/attack-path-graph-layout";
import { graphEdgeEvidence, graphEvidenceDash } from "@/lib/graph-edge-evidence";
import { internetExposure, INTERNET_ANCHOR_ID, withInternetAnchor } from "@/lib/graph-internet-context";
import { agentIdentityReach } from "@/lib/graph-scope-evidence";

type Flow = { nodes: Node<LineageNodeData>[]; edges: Edge[] };
const SERVER = new Set(["server", "mcp_server"]);

/** A reading projection of recorded connections. Inverse hosting retains its original receipt;
 * Internet and finding groups are display context and never enter the persisted graph. */
export function agentPathGraph(graph: UnifiedGraphData, flow: Flow, root: string, inspect: (id: string, label: string) => void, entry: "exposure" | "identity" = "exposure", selectIdentity?: () => void): Flow {
  const records = new Map(graph.nodes.map(node => [node.id, node]));
  const servers = new Set(graph.edges.filter(edge => edge.source === root && edge.relationship === "uses" && SERVER.has(records.get(edge.target)?.entity_type ?? "")).map(edge => edge.target));
  const receipts = new Map(graph.edges.map(edge => [edge.id, edge]));
  const peers = new Map<string, string[]>();
  for (const node of graph.nodes) {
    if (node.id === root || node.entity_type !== "agent") continue;
    const incident = graph.edges.filter(edge => edge.source === node.id || edge.target === node.id);
    if (incident.length && incident.every(edge => edge.source === node.id && edge.relationship === "uses" && servers.has(edge.target))) {
      peers.set(node.id, incident.map(edge => edge.target));
    }
  }
  const access = graph.edges.find(edge => edge.target === root && edge.relationship === "can_access" && records.get(edge.source)?.entity_type === "role");
  const assumption = graph.edges.find(edge => edge.target === access?.source && edge.relationship === "assumes");
  const identity = new Set([access?.source, assumption?.source].filter((id): id is string => !!id));
  const hosted = new Set(graph.edges.filter(edge => edge.source === root && edge.relationship === "hosted_on").map(edge => edge.target));
  let nodes: Node<LineageNodeData>[] = flow.nodes.filter(node => !peers.has(node.id) && !node.data.displayOnly && !(entry === "exposure" ? identity.has(node.id) : hosted.has(node.id))).map(node => ({ ...node,
    data: { ...node.data, captionAbove: false, scopePeers: [...peers].filter(([, targets]) => targets.includes(node.id)).map(([id]) => ({ id, label: records.get(id)!.label, inspect: () => inspect(id, records.get(id)!.label) })) },
  }));
  const ids = new Set(nodes.map(node => node.id));
  let edges: Edge[] = flow.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) && !edge.data?.displayOnly).map(edge => {
    const record = receipts.get(edge.id)!;
    const evidence = graphEdgeEvidence(record.evidence ?? {});
    return hostReading({ ...edge, source: record.source, target: record.target,
      sourceHandle: null, targetHandle: null,
      style: { ...edge.style, strokeDasharray: graphEvidenceDash(evidence.mode) },
      data: { ...edge.data, originalSource: record.source, originalTarget: record.target,
        evidenceMode: evidence.mode, directOverview: true, quietLabel: record.id !== access?.id, labelVisibility: record.id === access?.id ? "show" : "auto", directionEmphasis: true },
    }, record, records);
  });
  // A tool its drawn server provides is reached once; the agent's invocation receipt stays in the neighbourhood view.
  edges = edges.filter(edge => edge.data?.relationship !== "invoked" || !edges.some(link => link.target === edge.target && link.data?.relationship === "provides_tool" && servers.has(link.source)));
  const contextual = entry === "exposure" ? withInternetAnchor(nodes, edges) : { nodes, edges };
  nodes = contextual.nodes; edges = contextual.edges.map(edge => edge.data?.displayOnly ? {
    ...edge, style: { ...edge.style, strokeDasharray: undefined },
    // The line discloses an explicit true node attribute, not an inferred permission or runtime receipt.
    data: { ...edge.data, relationshipLabel: "Internet exposure · recorded internet_exposed flag", evidenceMode: "static", traversable: false },
  } : edge);
  const byId = new Map(nodes.map(node => [node.id, node]));
  const exposedHost = edges.find(edge => edge.target === root && edge.data?.inverseRecordedRelationship && internetExposure(byId.get(edge.source)?.data.attributes) === true)?.source;
  // A host reached through an internet-facing endpoint (a load-balanced service) enters through that endpoint.
  const fronted = exposedHost ? undefined : edges.find(edge => edge.data?.relationship === "exposed_to" && hosted.has(edge.target) && internetExposure(byId.get(edge.source)?.data.attributes) === true);
  const hub = exposedHost ?? fronted?.target;
  const hasImpact = (id: string) => graph.edges.some(edge => edge.source === id && ["provides_tool", "exposes_cred"].includes(edge.relationship));
  const rankedServers = [...servers].sort((a, b) => Number(hasImpact(b)) - Number(hasImpact(a)) || (byId.get(b)?.data.findingAggregate?.issue_count ?? 0) - (byId.get(a)?.data.findingAggregate?.issue_count ?? 0) || a.localeCompare(b));
  const impact = edges.filter(edge => edge.source === rankedServers[0] && ["provides_tool", "exposes_cred"].includes(String(edge.data?.relationship)));
  const tool = impact.find(edge => records.get(edge.target)?.attributes.tool_class === "shell")?.target
    ?? impact.find(edge => edge.data?.relationship === "provides_tool")?.target ?? impact[0]?.target;
  const entryIds = entry === "identity" ? [...(assumption ? [assumption.source] : []), ...(access ? [access.source] : [])] : exposedHost ? [INTERNET_ANCHOR_ID, exposedHost] : fronted ? [INTERNET_ANCHOR_ID, fronted.source, fronted.target] : internetExposure(byId.get(root)?.data.attributes) === true ? [INTERNET_ANCHOR_ID] : [];
  // Only a single explicit incoming platform can lead a local reading.
  // This is association context, never evidence of network ingress.
  if (entry === "exposure" && !entryIds.length) {
    const platforms = edges.filter(edge => edge.target === root && edge.data?.relationship === "platform_for"
      && records.get(edge.source)?.entity_type === "provider");
    if (platforms.length === 1) entryIds.push(platforms[0]!.source);
  }
  // An exposed credential's recorded access ends the story at the data it opens, crown jewels first.
  const reach = edges.filter(edge => edge.data?.relationship === "can_access" && impact.some(link => link.target === edge.source));
  const jewel = (id: string) => (records.get(id)?.attributes.risk_context as { crown_jewel?: unknown } | undefined)?.crown_jewel === true;
  const ending = [...reach].sort((a, b) => Number(jewel(b.target)) - Number(jewel(a.target)) || a.target.localeCompare(b.target))[0];
  // Without a credential to follow, the story ends at the data the agent's own identity can open.
  const own = ending ? undefined : agentIdentityReach(graph, root).find(pair => pair.every(id => byId.has(id)));
  const tail = ending ? [ending.source, ending.target] : own ?? (tool ? [tool] : []);
  const primary = own ? [...entryIds, root, ...own] : [...entryIds, root, ...rankedServers.slice(0, 1), ...tail];
  const branchLanes = new Map<string, number>();
  for (const edge of [...impact, ...reach]) if (!tail.includes(edge.target)) branchLanes.set(edge.target, 1);
  for (const server of rankedServers.slice(own ? 0 : 1)) branchLanes.set(server, 1);

  // The API already excludes nested issues by stable issue key. Different
  // scopes can legitimately have identical finding titles.
  const shown = new Set<string>();
  for (const owner of [...(hub && entry === "exposure" ? [hub] : []), root, ...rankedServers]) {
    const asset = byId.get(owner)!, aggregate = asset.data.findingAggregate;
    if (!aggregate?.issue_count || !asset.data.onExploreFindings) continue;
    const key = aggregate.issue_count === 1 && asset.data.soleFinding?.issue_key;
    if (key && shown.has(key)) continue;
    if (key) shown.add(key);
    const id = `display:scope-findings:${owner}`;
    const group: Node<LineageNodeData> = { id, type: "findingGroupNode", position: { x: 0, y: 0 }, data: {
      label: aggregate.issue_count === 1 && asset.data.soleFinding ? asset.data.soleFinding.label : `Findings (${aggregate.issue_count})`, nodeType: "misconfiguration", displayOnly: true, displayTargetId: owner,
      description: asset.data.label, findingAggregate: aggregate, readingFindings: { count: aggregate.issue_count, expanded: false, severity: issueSeverity(aggregate), toggle: asset.data.onExploreFindings },
    } };
    nodes.push(group);
    edges.push({ id: `${id}:disclosure`, source: owner, target: id, type: "smoothstep",
      data: { displayOnly: true, traversable: false, relationship: "finding_group", relationshipLabel: "Open scope findings", directOverview: true, quietLabel: true, directionEmphasis: false },
    });
    // Path cards carry their findings above; a branch card below it, on the side away from the path.
    branchLanes.set(id, primary.includes(owner) ? -1 : (branchLanes.get(owner) ?? 1) + 1);
  }
  const columns = new Map(primary.map((id, index) => [id, index]));
  // A branch card sits one column past its deepest placed parent (a tool its server provides, not the agent's invoke).
  for (let pass = 0; pass < nodes.length; pass++) for (const edge of edges) {
    if (columns.has(edge.source) && !primary.includes(edge.target) && (columns.get(edge.target) ?? -Infinity) < columns.get(edge.source)! + 1) columns.set(edge.target, Math.min(columns.get(edge.source)! + 1, primary.length + 1));
    if (columns.has(edge.target) && !columns.has(edge.source)) columns.set(edge.source, columns.get(edge.target)! - 1);
  }
  for (const node of nodes) if (!columns.has(node.id)) columns.set(node.id, 0);
  for (const node of nodes) if (node.type === "findingGroupNode") columns.set(node.id, columns.get(String(node.data.displayTargetId))!);
  // A server can expose both a credential and a tool. Leave a column for
  // the credential so its own link enters the tool from the left, below the
  // direct server link. Do not move a tool that continues to another hop.
  if (tool && primary.at(-1) === tool && !edges.some(edge => edge.source === tool)) {
    const via = edges.find(edge => edge.target === tool && edge.data?.relationship === "reaches_tool"
      && records.get(edge.source)?.entity_type === "credential" && columns.get(edge.source) === columns.get(tool));
    if (via) columns.set(tool, columns.get(tool)! + 1);
  }
  const model: AttackPathGraphModel = {
    nodes: nodes.map(node => ({ id: node.id, kind: "entity", role: primary.includes(node.id) ? "path" : "branch", label: node.data.label, typeLabel: "", entityType: node.data.entityType ?? node.data.nodeType, findings: [], markers: [] })),
    edges: edges.map(edge => ({ id: edge.id, source: edge.source, target: edge.target, relationship: String(edge.data?.relationship), relationshipLabel: "", evidence: "inferred", onPath: false, bidirectional: false })),
    pathNodeIds: primary, connectedPathCount: 0, omittedConnectedPaths: 0, sameFindingPaths: 0,
  };
  const layout = layoutAttackPathGraph(model, "LR", columns, { lanes: branchLanes, rankGap: 64 });
  const pathPairs = new Set(primary.slice(1).map((id, index) => `${primary[index]}\0${id}`));
  // One amber route, to the data the path ends at; other capabilities branch in the structure colour.
  const exposure = primary[0] === INTERNET_ANCHOR_ID;
  const small = !exposure && nodes.filter(node => !node.data.displayOnly).length <= 7
    && edges.filter(edge => !edge.data?.displayOnly).length <= 6;
  return {
    nodes: nodes.map(node => ({ ...node, position: layout.positions.get(node.id)!, style: { ...node.style, width: 152, "--graph-node-card-width": "152px" },
      data: { ...node.data, scopePorts: true,
        ...(node.id === "provider:bundled-first-run-sample" && records.get(root)?.attributes.source === "bundled-first-run-sample"
          ? { sampleOrigin: true } : {}),
        scopeFindingLabel: false, pathPresentation: true,
        ...(node.id === root && entry === "exposure" && access ? { scopeAdmin: { label: records.get(access.source)!.label, inspect: selectIdentity ?? (() => inspect(access.source, records.get(access.source)!.label)) } } : {}),
        readingFindingsGroup: nodes.some(group => group.type === "findingGroupNode" && group.data.displayTargetId === node.id),
        semanticLayout: true, roomyName: node.id === INTERNET_ANCHOR_ID, internetAnchored: exposure, readingFocus: node.id === root } })),
    edges: edges.map(edge => {
      const privilege = edge.id === access?.id;
      const onPath = exposure && pathPairs.has(`${edge.source}\0${edge.target}`);
      const severity = byId.get(edge.source)?.data.findingAggregate;
      const rating = edge.data?.relationship === "finding_group" && issueSeverity(severity);
      const color = rating ? `var(--severity-ring-${rating})` : privilege ? "var(--graph-edge-risk)" : onPath ? "var(--graph-edge-exposure)" : edge.data?.relationship === "reaches_tool" || edge.data?.relationship === "exposes_cred"
        ? "var(--graph-edge-access)" : "var(--graph-edge-structure)";
      const from = layout.positions.get(edge.source)!, to = layout.positions.get(edge.target)!;
      const disclosure = edge.data?.relationship === "finding_group", below = to.y > from.y;
      if (disclosure) return { ...edge, type: "smoothstep", sourceHandle: below ? "context-down" : "context-up", targetHandle: below ? "from-above" : "from-below",
        style: { ...edge.style, opacity: 0.78, stroke: color, strokeWidth: 1.7 },
        data: { ...edge.data, exposurePath: false, directOverview: true, directionEmphasis: false, quietLabel: true, labelVisibility: "auto" } };
      // Enter on the outer side of the column. Crossing between opposite
      // sides would put the line through the upper card's caption.
      const outsideColumn = from.x === to.x && from.y !== to.y;
      const relation = edge.data?.relationship;
      const inferred = relation === "reaches_tool" && edge.data?.evidenceMode === "inferred";
      const verb = inferred ? "Possible use" : relation === "exposes_cred" ? "References"
        : relation === "provides_tool" ? "Provides" : relation === "platform_for" ? "Source" : undefined;
      const showVerb = privilege || (small && !outsideColumn && (from.y === to.y || inferred || relation === "exposes_cred") && !edge.data?.displayOnly);
      return { ...edge, ...(showVerb && verb ? { label: verb } : {}), type: "smoothstep", sourceHandle: to.y < from.y ? "scope-out-0" : to.x < from.x ? "context" : "scope-out-1", targetHandle: outsideColumn || to.x < from.x ? "context" : privilege ? "scope-in-lower-left" : from.y > to.y ? "scope-in-2" : "scope-in-1",
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 13, height: 11 },
        style: { ...edge.style, opacity: 1, stroke: color, strokeWidth: onPath ? 2.4 : 2 },
        data: { ...edge.data, exposurePath: onPath, lateDescent: to.y > from.y && to.x > from.x, directOverview: true, earlyRise: privilege && from.y > to.y, directionEmphasis: true, outsideColumn, quietLabel: !showVerb, labelVisibility: showVerb ? "show" : "auto" },
      };
    }),
  };
}
