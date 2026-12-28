import { assetKindLabel } from "@/lib/asset-icon-registry";
import { topologyAgentTypeLabel } from "@/lib/agent-topology-graph";
import type { LineageNodeData } from "@/components/lineage-nodes";

/** The registry a package came from, named beside its version so the registry mark on the card reads. */
const REGISTRY_PACKAGE: Record<string, string> = {
  npm: "npm package", pypi: "PyPI package", golang: "Go module", cargo: "crates.io package", nuget: "NuGet package", gem: "RubyGems package", composer: "Packagist package", maven: "Maven package",
};

/** Presentation only: full canonical labels remain in the tooltip and inspector. */
export function mcpNodeCaption(data: LineageNodeData, title: string, canonical = false) {
  const caption = baseCaption(data, title, canonical);
  return data.flowNote ? { ...caption, meta: `${caption.meta} · ${data.flowNote}` } : caption;
}

function baseCaption(data: LineageNodeData, title: string, canonical: boolean) {
  if (data.displayOnly && data.readingLabel) return { title, meta: data.readingLabel };
  if (data.nodeType === "package") {
    const name = title.replace(/^@[^/]+\//, "").replace(/@[^@]+$/, "");
    const version = data.version ?? title.match(/@([^@/]+)$/)?.[1];
    const registry = REGISTRY_PACKAGE[data.ecosystem ?? ""] ?? "Package";
    if (canonical && version && title.endsWith(`@${version}`)) return { title, meta: registry };
    return { title: canonical ? title : name, meta: [registry, version].filter(Boolean).join(" · ") };
  }
  if (data.nodeType === "server" || data.nodeType === "sharedServer") {
    return { title, meta: ["MCP server", data.identityContext].filter(Boolean).join(" · ") };
  }
  if (["misconfiguration", "vulnerability"].includes(data.nodeType)) {
    // Preserve complete advisory identifiers. Long prose is a preview; the
    // canonical title remains in the node tooltip, accessible name and drawer.
    const preview = data.nodeType === "misconfiguration" && title.length > 56 && title.includes(" ")
      ? `${title.slice(0, 53).replace(/\s+\S*$/, "")}…` : title;
    return { title: preview, meta: [data.severity, "Finding"].filter(Boolean).join(" · ") };
  }
  if (data.attributes?.kubernetes_kind === "Ingress") return { title, meta: "Kubernetes ingress" };
  // Say which kind of Service this is: ClusterIP routes stay inside the cluster.
  if (data.attributes?.kubernetes_kind === "Service" && typeof data.attributes.service_type === "string") {
    const type = data.attributes.service_type;
    return { title, meta: `${type === "ClusterIP" || type === "ExternalName" ? `${type} (internal)` : type}` };
  }
  return { title, meta: data.nodeType === "agent" ? "Client" : data.nodeType === "credential" ? "Credential reference" : assetKindLabel({ nodeType: data.nodeType, entityType: data.entityType, attributes: data.attributes }) };
}

/** The line under a node's name: its kind, never a repeat of the name ("Claude Desktop / Claude Desktop"). */
export function graphGenericKind(data: LineageNodeData, repository: boolean): string {
  return repository ? "Repository" : data.nodeType === "agent" ? "Agent"
    : assetKindLabel({ entityType: data.entityType, nodeType: data.nodeType, attributes: data.attributes, provider: data.dimensions?.cloud_provider });
}

/** A kind line equal to the name says nothing; fall back to the generic kind. */
export function unlessRepeatsName(line: string | undefined, title: string, generic: string): string {
  return line && line.trim().toLowerCase() !== title.trim().toLowerCase() ? line : generic;
}

export function graphNodeKindLine(data: LineageNodeData, title: string, captionMeta: string | undefined, repository: boolean): string {
  const generic = graphGenericKind(data, repository);
  const stated = (data.nodeType === "misconfiguration" && data.attributes?.finding_kind === "iac" ? "IaC finding" : captionMeta) ?? data.readingLabel
    ?? (data.nodeType === "agent" && data.agentType ? topologyAgentTypeLabel(data.agentType) : undefined);
  return unlessRepeatsName(stated, title, generic);
}
