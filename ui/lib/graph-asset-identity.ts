import { assetKind, assetKindLabel } from "@/lib/asset-icon-registry";
import { entitySource, vendorSourceFor } from "@/lib/agent-source";
import { lineageNodeTypeForEntity } from "@/lib/graph-entity-mapping";
import type { UnifiedNode } from "@/lib/graph-schema";

/** Keep the recorded subtype, provider and provider basis together. Never infer them from names. */
export function graphAssetIdentity(node: UnifiedNode) {
  const attributes = node.attributes ?? {};
  const nodeType = lineageNodeTypeForEntity(node.entity_type) ?? undefined;
  const input = { entityType: node.entity_type, nodeType, attributes, provider: node.dimensions?.cloud_provider };
  const workflow = node.entity_type === "ci_job" && attributes.source === "github-actions";
  const source = workflow ? vendorSourceFor("github") : entitySource({
    nodeType, attributes, dimensions: node.dimensions, dataSources: node.data_sources,
  });
  const basis = workflow || nodeType === "agent" ? undefined : {
    cloud_provider_basis: attributes.cloud_provider_basis,
    cloud_provider_source: attributes.cloud_provider_source,
  };
  return { kind: assetKind(input), label: assetKindLabel(input), source, basis };
}

export type GraphAssetIdentity = ReturnType<typeof graphAssetIdentity>;
