import { agentDisplayName } from "@/lib/display-name";
import type { FindingColumnProfile } from "@/lib/finding-columns";
import type { EnrichedVuln } from "@/lib/findings-view";
import { packageVersionLabel } from "@/lib/package-version-label";

export type FindingGrouping = "none" | "asset" | "agent";
export const FINDING_GROUPINGS: { key: FindingGrouping; label: string }[] = [
  { key: "none", label: "All" },
  { key: "asset", label: "By asset" },
  { key: "agent", label: "By agent" },
];

export const GROUP_SEVERITY_BANDS = ["critical", "high", "medium", "low", "info", "unknown"] as const;
export type GroupSeverityBand = (typeof GROUP_SEVERITY_BANDS)[number];

export interface FindingGroup {
  key: string;
  label: string;
  rows: EnrichedVuln[];
  severity: Record<GroupSeverityBand, number>;
}

const NO_AGENT = "No agent linked";
const NO_ASSET = "No asset recorded";
const PLACEHOLDER_PACKAGE = "asset";

function band(severity: string | undefined): GroupSeverityBand {
  const value = (severity ?? "").toLowerCase();
  return (GROUP_SEVERITY_BANDS as readonly string[]).includes(value) ? (value as GroupSeverityBand) : "unknown";
}

function assetOf(vuln: EnrichedVuln): { key: string; label: string } {
  const pkg = vuln.packages[0];
  if (pkg && pkg !== PLACEHOLDER_PACKAGE) {
    const label = packageVersionLabel(vuln);
    return { key: `pkg:${label}`, label };
  }
  const asset = vuln.occurrences?.[0]?.asset;
  const name = asset?.name || asset?.stable_id || vuln.node_id;
  return name ? { key: `asset:${name}`, label: name } : { key: "asset:none", label: NO_ASSET };
}

function agentsOf(vuln: EnrichedVuln): { key: string; label: string }[] {
  const agents = [...new Set(vuln.agents.filter(Boolean))];
  return agents.length ? agents.map((agent) => ({ key: agent, label: agentDisplayName(agent) })) : [{ key: "agent:none", label: NO_AGENT }];
}

function worstRank(group: FindingGroup): number {
  const index = GROUP_SEVERITY_BANDS.findIndex((key) => group.severity[key] > 0);
  return index === -1 ? GROUP_SEVERITY_BANDS.length : index;
}

/** Group the rows already loaded for this page. Never fetches; a row under several agents appears in each. */
export function groupFindingsOnPage(rows: EnrichedVuln[], grouping: FindingGrouping): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  const add = (key: string, label: string, vuln: EnrichedVuln) => {
    let group = groups.get(key);
    if (!group) {
      group = { key, label, rows: [], severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 } };
      groups.set(key, group);
    }
    group.rows.push(vuln);
    group.severity[band(vuln.severity)] += 1;
  };
  for (const vuln of rows) {
    if (grouping === "none") add("all", "All findings", vuln);
    else if (grouping === "asset") { const asset = assetOf(vuln); add(asset.key, asset.label, vuln); }
    else for (const agent of agentsOf(vuln)) add(agent.key, agent.label, vuln);
  }
  const unattributed = (group: FindingGroup) => group.label === NO_AGENT || group.label === NO_ASSET;
  return [...groups.values()].sort((a, b) =>
    Number(unattributed(a)) - Number(unattributed(b)) || worstRank(a) - worstRank(b) || b.rows.length - a.rows.length || a.label.localeCompare(b.label));
}

const KEY = "agent-bom:findings-grouping:v1";
function storageKey(profile: FindingColumnProfile): string { return profile === "all" ? KEY : `${KEY}:${profile}`; }

/** Stored beside the column preferences; only the grouping key is kept, never query or finding data. */
export function readFindingGrouping(profile: FindingColumnProfile = "all"): FindingGrouping {
  try {
    const raw: unknown = JSON.parse(window.localStorage.getItem(storageKey(profile)) ?? "null");
    if (!raw || typeof raw !== "object") return "none";
    const { version, grouping } = raw as Record<string, unknown>;
    return version === 1 && FINDING_GROUPINGS.some((item) => item.key === grouping) ? (grouping as FindingGrouping) : "none";
  } catch { return "none"; }
}

export function writeFindingGrouping(grouping: FindingGrouping, profile: FindingColumnProfile = "all"): void {
  try { window.localStorage.setItem(storageKey(profile), JSON.stringify({ version: 1, grouping })); } catch { /* Preference storage is optional. */ }
}
