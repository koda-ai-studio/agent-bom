import { Box } from "lucide-react";
import { ASSET_KINDS, assetIcon } from "@/lib/asset-icon-registry";
import type { EntityIcon, LineageNodeType } from "@/lib/entity-icons";

/** The recorded subtype of a `container` node: an image artifact or a running workload. */
export type ContainerKind = "image" | "workload";

/** Reads only the backend's `container_kind` attribute; labels and ids never decide it. */
export function containerKind(nodeType: LineageNodeType | string | undefined, attributes?: Record<string, unknown>): ContainerKind | undefined {
  if (nodeType !== "container") return undefined;
  const kind = attributes?.container_kind;
  return kind === "image" || kind === "workload" ? kind : undefined;
}

/** The registry glyph for a node, refined by its recorded subtype (image vs workload, bucket vs database…). */
export function nodeGlyph(nodeType: LineageNodeType | string | undefined, attributes?: Record<string, unknown>, entityType?: string, provider?: string | null): EntityIcon {
  if (attributes?.kubernetes_kind === "Pod") return Box;
  if (attributes?.kubernetes_kind === "Service") return ASSET_KINDS.network.icon;
  if (attributes?.kubernetes_kind === "ReplicaSet") return ASSET_KINDS.package.icon;
  if (attributes?.container_kind === "runtime") return ASSET_KINDS.workload.icon;
  return assetIcon({ nodeType, entityType, attributes, provider });
}
