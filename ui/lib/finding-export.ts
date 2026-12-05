import { findingRowTitle } from "@/lib/finding-row-display";
import type { EnrichedVuln } from "@/lib/findings-view";

export type FindingExportRecord = Record<string, string | number | boolean | null>;

/** Flat records built only from rows already loaded in the browser. */
export function findingExportRecords(rows: EnrichedVuln[]): FindingExportRecord[] {
  return rows.map((vuln) => ({
    id: vuln.id,
    finding_id: vuln.finding_id ?? null,
    title: findingRowTitle(vuln).title,
    severity: vuln.severity ?? null,
    package: vuln.packages[0] ?? null,
    version: vuln.current_version ?? null,
    fixed_version: vuln.fixed_version ?? null,
    kev: Boolean(vuln.is_kev ?? vuln.cisa_kev),
    epss: typeof vuln.epss_score === "number" ? vuln.epss_score : null,
    cvss: typeof vuln.cvss_score === "number" ? vuln.cvss_score : null,
    reachable: vuln.graph_reachable ?? null,
    agents: vuln.agents.join("; "),
    credentials: vuln.exposed_credentials.join("; "),
    occurrences: vuln.occurrence_count ?? 1,
    owner: vuln.owner ?? null,
    sla_due_at: vuln.sla_due_at ?? null,
    first_seen: vuln.first_seen ?? null,
    last_seen: vuln.last_observed ?? vuln.last_seen ?? null,
  }));
}

/** Leading characters a spreadsheet would evaluate as a formula. */
const FORMULA_PREFIX = /^[=+\-@\t\r]/;

function csvCell(value: FindingExportRecord[string]): string {
  if (value === null) return "\"\"";
  const text = typeof value === "string" && FORMULA_PREFIX.test(value) ? `'${value}` : String(value);
  return `"${text.replaceAll("\"", "\"\"")}"`;
}

export function findingsToCsv(records: FindingExportRecord[]): string {
  if (records.length === 0) return "";
  const header = Object.keys(records[0]!);
  return [header.map(csvCell).join(","), ...records.map((record) => header.map((key) => csvCell(record[key] ?? null)).join(","))].join("\n") + "\n";
}

export function downloadText(text: string, filename: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
