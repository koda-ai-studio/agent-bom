import type { AssetKind } from "@/lib/asset-icon-registry";
import type { LineageNodeType } from "@/lib/entity-icons";

// A ring and its symbol share one family colour. Severity stays on the finding badge.
export const pathTone = {
  workload: "text-blue-700 dark:text-blue-300",
  package: "text-indigo-700 dark:text-indigo-300",
  agent: "text-violet-700 dark:text-violet-300",
  identity: "text-purple-700 dark:text-purple-300",
  data: "text-emerald-700 dark:text-emerald-300",
  exposure: "text-orange-700 dark:text-orange-300",
  finding: "text-rose-600 dark:text-rose-300",
  service: "text-teal-700 dark:text-teal-300",
  context: "text-slate-600 dark:text-slate-300",
};

export function assetTone(kind?: LineageNodeType | null, subtype?: AssetKind): keyof typeof pathTone {
  switch (subtype) {
    case "bucket": case "database": case "warehouse": case "table": case "data_share": case "stage": return "data";
    case "network": case "api_gateway": case "endpoint": case "firewall": return "exposure";
    case "ai_service": case "ml_workspace": case "model": case "agent": return "agent";
    case "job": case "ci_job": case "repository": case "image": case "registry": return "package";
    case "workload": case "application": case "function": case "cluster": return "workload";
  }
  switch (kind) {
    case "container": case "cluster": case "cloudResource": return "workload";
    case "package": case "sourceFile": case "codeModule": case "ciJob": return "package";
    case "agent": case "model": return "agent";
    case "user": case "group": case "role": case "policy": case "serviceAccount":
    case "servicePrincipal": case "managedIdentity": case "federatedIdentity":
    case "credential": case "accessGrant": case "accessPolicy": return "identity";
    case "dataset": case "dataStore": return "data";
    case "apiGateway": return "exposure";
    case "vulnerability": case "misconfiguration": case "driftIncident": return "finding";
    case "server": case "sharedServer": case "tool": case "toolCall": return "service";
    default: return "context";
  }
}
