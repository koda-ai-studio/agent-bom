/** Current inventory is a projection. Its edges retain the original scan IDs. */
export type ScanScope = {
  scan_id: string;
  tenant_id?: string | undefined;
  snapshot_generation?: string | null | undefined;
  projection_source_scan_ids?: string[] | undefined;
};

export function sourceScans(graph: ScanScope): Set<string> {
  const { scan_id: scan, snapshot_generation: revision, projection_source_scan_ids: ids } = graph;
  if (!scan) return new Set();
  if (!scan.startsWith("current-estate:")) return new Set([scan]);
  if (!graph.tenant_id || !revision || scan !== "current-estate:" + revision || !Array.isArray(ids)) return new Set();
  return new Set(ids.filter(id => typeof id === "string" && !!id && !id.startsWith("current-estate:")));
}
