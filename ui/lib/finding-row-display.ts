import { humanizeEnum } from "@/lib/enum-labels";
import { findingSecondaryText, type EnrichedVuln } from "@/lib/findings-view";

const PLACEHOLDER_PACKAGE = "asset";
const ADVISORY_ID = /^(CVE|GHSA|OSV|PYSEC|RUSTSEC|GO|MAL)-/i;

export interface FindingRowTitle {
  /** One human line built only from row data. */
  title: string;
  /** Advisory id shown as the secondary line; null when the title already is the id. */
  advisoryId: string | null;
}

function firstLine(text: string): string {
  return text.split(/\r?\n/).map((line) => line.trim()).find(Boolean) ?? "";
}

const VULNERABILITY_TYPES = new Set(["cve", "vulnerability", "vuln"]);

function bareName(pkg: string, version: string | undefined): string {
  return version && pkg.endsWith(`@${version}`) ? pkg.slice(0, -(version.length + 1)) : pkg;
}

/**
 * Summary or description; else "Vulnerable package: <name> <version>" for a
 * vulnerability; else a descriptive (non-advisory) id; else "<package>: <type>";
 * else the bare id. Never invents text.
 */
export function findingRowTitle(vuln: EnrichedVuln): FindingRowTitle {
  const id = (vuln.id ?? "").trim();
  const secondary = findingSecondaryText(vuln);
  const summary = secondary ? firstLine(secondary) : "";
  if (summary) return { title: summary, advisoryId: id || null };
  const pkg = vuln.packages[0]?.trim();
  const realPackage = pkg && pkg !== PLACEHOLDER_PACKAGE ? pkg : "";
  const type = vuln.finding_type?.trim() ?? "";
  const version = vuln.current_version?.trim();
  if (realPackage && VULNERABILITY_TYPES.has(type.toLowerCase())) {
    const name = bareName(realPackage, version);
    return { title: `Vulnerable package: ${version ? `${name} ${version}` : name}`, advisoryId: id || null };
  }
  if (/\s/.test(id) && !ADVISORY_ID.test(id)) return { title: id, advisoryId: null };
  if (realPackage && type) {
    const name = bareName(realPackage, version);
    return { title: `${version ? `${name} ${version}` : name}: ${humanizeEnum(type)}`, advisoryId: id || null };
  }
  return { title: id, advisoryId: null };
}

export interface FindingReachSummary {
  label: string;
  title: string;
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

/** Compact "2 agents · 1 credential" from the row's own reach fields; null when the row carries none. */
export function findingReachSummary(vuln: Pick<EnrichedVuln, "agents" | "exposed_credentials">): FindingReachSummary | null {
  const agents = [...new Set((vuln.agents ?? []).filter(Boolean))];
  const credentials = [...new Set((vuln.exposed_credentials ?? []).filter(Boolean))];
  if (agents.length === 0 && credentials.length === 0) return null;
  const parts = [agents.length ? plural(agents.length, "agent") : "", credentials.length ? plural(credentials.length, "credential") : ""].filter(Boolean);
  const lines = [agents.length ? `Agents: ${agents.join(", ")}` : "", credentials.length ? `Credentials: ${credentials.join(", ")}` : ""].filter(Boolean);
  return { label: parts.join(" · "), title: lines.join("\n") };
}
