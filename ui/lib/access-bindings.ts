import type { UnifiedEdge } from "./graph-schema";

export interface RoleBinding {
  provider: "azure" | "gcp";
  binding_id: string;
  scope: string;
  role_id: string;
  role_name?: string;
  conditional: boolean;
}

function isBinding(value: unknown): value is RoleBinding {
  if (!value || typeof value !== "object") return false;
  const r = value as Record<string, unknown>;
  return (r.provider === "azure" || r.provider === "gcp") &&
    typeof r.conditional === "boolean" &&
    [r.scope, r.role_id, r.binding_id].every(v => typeof v === "string" && v.trim()) &&
    (r.role_name == null || typeof r.role_name === "string");
}

export function roleBindings(edge: UnifiedEdge): RoleBinding[] {
  const receipts = edge.evidence?.grant_receipts;
  if (edge.relationship !== "role_binding" || edge.traversable !== false ||
      edge.evidence?.source !== "cloud-role-binding" || edge.evidence.tier !== "recorded" ||
      !Array.isArray(receipts) || !receipts.every(isBinding)) return [];
  return receipts;
}
