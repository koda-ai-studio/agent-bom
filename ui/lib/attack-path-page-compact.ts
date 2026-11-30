/**
 * Expands a `GET /v1/graph/attack-paths?view=compact` page into the full page.
 *
 * The compact view sends each distinct hop entity, hop receipt, relationship and
 * repeated evidence object once in `interned`; each path carries integer indexes
 * into those tables, and ExposurePath fields named in `derived` equal the path
 * record's own fields. Edges drop the fields named in `interned.edge_derived`
 * and carry evidence and provenance as `object_refs`. The encoding is documented in
 * `agent_bom/core/path_page_compact.py`, which produces it.
 */

import { ApiValidationError } from "./api-errors";

type JsonRecord = Record<string, unknown>;
type InternedTable = "entities" | "hop_evidence" | "relationships" | "objects";
type Tables = Partial<Record<InternedTable, unknown[]>> & { edge_derived?: unknown };

const DERIVED_FIELDS: Record<string, string> = {
  nodeIds: "hops",
  summary: "summary",
  reachabilityBasis: "reachability_basis",
  findings: "finding_ids",
};

const EXPOSURE_REFS: Record<string, { field: string; table: InternedTable; list: boolean }> = {
  sourceRef: { field: "source", table: "entities", list: false },
  targetRef: { field: "target", table: "entities", list: false },
  hopRefs: { field: "hops", table: "entities", list: true },
  relationshipRefs: { field: "relationships", table: "relationships", list: true },
  hopEvidenceRefs: { field: "hopEvidence", table: "hop_evidence", list: true },
};

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function lookup(tables: Tables, table: InternedTable, index: unknown): unknown {
  const value = typeof index === "number" ? tables[table]?.[index] : undefined;
  if (value === undefined) throw new Error(`Compact attack-path page references missing interned.${table}[${String(index)}]`);
  // Each path gets its own copy so a consumer that edits one path never edits another.
  return isRecord(value) ? { ...value } : value;
}

function edgeIds(path: JsonRecord): string[] {
  const hops = Array.isArray(path.hops) ? path.hops : [];
  const edges = Array.isArray(path.edges) ? path.edges : [];
  return edges.slice(0, Math.max(hops.length - 1, 0)).map((edge, index) => `${String(edge)}:${String(hops[index])}:${String(hops[index + 1])}`);
}

function assignObjectRefs(target: JsonRecord, refs: unknown, tables: Tables): void {
  if (!isRecord(refs)) return;
  for (const [field, index] of Object.entries(refs)) target[field] = lookup(tables, "objects", index);
}

function expandExposure(compact: JsonRecord, path: JsonRecord, tables: Tables): JsonRecord {
  const exposure: JsonRecord = {};
  for (const [key, value] of Object.entries(compact)) {
    if (key === "derived" || key === "objectRefs") continue;
    if (key === "hopEvidenceExtraRefs") {
      const receipts = Array.isArray(path.hop_evidence) ? path.hop_evidence : [];
      exposure.hopEvidence = (Array.isArray(value) ? value : []).map((index, hop) => ({
        ...(isRecord(receipts[hop]) ? receipts[hop] : {}),
        ...(lookup(tables, "objects", index) as JsonRecord),
      }));
      continue;
    }
    const ref = EXPOSURE_REFS[key];
    if (!ref) {
      exposure[key] = value;
      continue;
    }
    exposure[ref.field] = ref.list
      ? (Array.isArray(value) ? value : []).map(index => lookup(tables, ref.table, index))
      : lookup(tables, ref.table, value);
  }
  assignObjectRefs(exposure, compact.objectRefs, tables);
  for (const field of Array.isArray(compact.derived) ? compact.derived : []) {
    if (field === "edgeIds") {
      exposure.edgeIds = edgeIds(path);
      continue;
    }
    const twin = DERIVED_FIELDS[String(field)];
    if (twin) exposure[String(field)] = path[twin];
  }
  return exposure;
}

function derivedEdgeValue(field: string, edge: JsonRecord): unknown {
  if (field === "id") return `${String(edge.relationship)}:${String(edge.source)}:${String(edge.target)}`;
  return field === "source_id" ? edge.source : edge.target;
}

function expandEdges(edges: unknown[], tables: Tables, derived: unknown): unknown[] {
  const fields = Array.isArray(derived) ? derived.map(String) : [];
  return edges.map((compactEdge) => {
    if (!isRecord(compactEdge)) return compactEdge;
    const { object_refs: objectRefs, ...edge } = compactEdge;
    assignObjectRefs(edge, objectRefs, tables);
    for (const field of fields) edge[field] = derivedEdgeValue(field, edge);
    return edge;
  });
}

export function expandCompactAttackPathPage<T>(page: T): T {
  if (!isRecord(page) || page.view !== "compact") return page;
  const tables = (isRecord(page.interned) ? page.interned : {}) as Tables;
  const paths = Array.isArray(page.attack_paths) ? page.attack_paths : [];
  const rest: JsonRecord = { ...page };
  delete rest.view;
  delete rest.interned;
  if (Array.isArray(page.edges)) rest.edges = expandEdges(page.edges, tables, tables.edge_derived);
  return {
    ...rest,
    attack_paths: paths.map((compactPath: unknown) => {
      if (!isRecord(compactPath)) return compactPath;
      const { hop_evidence_refs: hopRefs, exposure_path_compact: exposure, object_refs: objectRefs, ...path } = compactPath;
      if (Array.isArray(hopRefs)) path.hop_evidence = hopRefs.map(index => lookup(tables, "hop_evidence", index));
      assignObjectRefs(path, objectRefs, tables);
      if (isRecord(exposure)) path.exposure_path = expandExposure(exposure, path, tables);
      return path;
    }),
  } as T;
}

/** An API older than the compact page rejects `view` as an unknown parameter; the full page carries the same paths. */
export async function getCompactPathPage<T>(path: string, params: URLSearchParams, load: (url: string) => Promise<T>): Promise<T> {
  params.set("view", "compact");
  try {
    return expandCompactAttackPathPage(await load(`${path}?${params.toString()}`));
  } catch (error) {
    if (!(error instanceof ApiValidationError) || !/\bview\b/.test(error.message)) throw error;
    params.delete("view");
    return load(`${path}?${params.toString()}`);
  }
}
