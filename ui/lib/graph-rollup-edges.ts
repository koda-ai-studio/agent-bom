import type { UnifiedEdge } from "@/lib/graph-schema";

/**
 * Draws a server's finding rollup from the packages it restates. The producer names those
 * packages in ``derived_via``: the finding is theirs, and the server reaches it through them.
 * A package edge that is already drawn makes the rollup redundant; a partial page that loaded
 * only the rollup draws it from the package, marked as derived from the server's record.
 * A rollup naming a package that is not drawn stays the server's link, unchanged.
 */
export function attributeRollups<T extends Pick<UnifiedEdge, "id" | "source" | "target" | "relationship" | "evidence">>(edges: readonly T[], drawn: ReadonlySet<string>): T[] {
  const findingLinks = new Set(edges.filter(edge => edge.relationship === "vulnerable_to").map(edge => `${edge.source}\0${edge.target}`));
  const added = new Set<string>();
  return edges.flatMap(edge => {
    const via = edge.relationship === "vulnerable_to" ? edge.evidence?.derived_via : undefined;
    if (!Array.isArray(via) || !via.length || !via.every(holder => typeof holder === "string" && drawn.has(holder))) return [edge];
    return (via as string[]).flatMap(holder => {
      const key = `${holder}\0${edge.target}`;
      if (findingLinks.has(key) || added.has(key)) return [];
      added.add(key);
      return [{ ...edge, id: `${edge.id}:via:${holder}`, source: holder, evidence: { ...edge.evidence, rollup_of: edge.source } }];
    });
  });
}
