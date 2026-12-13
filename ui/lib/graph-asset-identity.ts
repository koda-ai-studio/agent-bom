import { assetKind, assetKindLabel } from "@/lib/asset-icon-registry";
import { entitySource } from "@/lib/agent-source";
import { lineageNodeTypeForEntity } from "@/lib/graph-entity-mapping";
import type { UnifiedNode } from "@/lib/graph-schema";

/** Keep the recorded subtype, provider and provider basis together. Never infer them from names. */
export function graphAssetIdentity(node: UnifiedNode) {
  const attributes = node.attributes ?? {};
  const nodeType = lineageNodeTypeForEntity(node.entity_type) ?? undefined;
  const input = { entityType: node.entity_type, nodeType, attributes, provider: node.dimensions?.cloud_provider };
  const source = entitySource({
    nodeType, attributes, dimensions: node.dimensions, dataSources: node.data_sources,
  });
  const basis = nodeType === "ciJob" || nodeType === "agent" ? undefined : {
    cloud_provider_basis: attributes.cloud_provider_basis,
    cloud_provider_source: attributes.cloud_provider_source,
  };
  const scope = attributes.scope as {account_id?: unknown} | undefined;
  const field = (label: string, value: unknown) =>
    typeof value === "string" && value.trim() ? ` · ${label}: ${value.trim()}` : "";
  const details = field("Service", attributes.cloud_service || attributes.service)
    + field("Account", attributes.account_id || scope?.account_id)
    + field("Environment", node.dimensions?.environment || attributes.environment);
  return { kind: assetKind(input), label: assetKindLabel(input), source, basis, details };
}

export type GraphAssetIdentity = ReturnType<typeof graphAssetIdentity>;
