import type { LaneEvidence } from "@/components/finding-lane-table";
import { humanizeEnum } from "@/lib/enum-labels";
import type { EnrichedVuln } from "@/lib/findings-view";
import { packageVersionLabel } from "@/lib/package-version-label";

export type FindingDrawerKind = "vulnerability" | "misconfiguration" | "secret" | "pii" | "identity" | "other";

export interface FindingDrawerHeading {
  /** Plain-language name built only from fields the finding carries. */
  title: string;
  /** Finding type, then the advisory or rule id when it is not already the title. */
  typeLine: string;
  kind: FindingDrawerKind;
}

const PLACEHOLDER_PACKAGE = "asset";
const ADVISORY_ID = /^(CVE|GHSA|OSV|PYSEC|RUSTSEC|GO|MAL|DLA|DSA|USN|RHSA|ALSA)-/i;
const VULNERABILITY_TYPES = new Set(["cve", "vulnerability", "vuln"]);

const KIND_LABEL: Record<Exclude<FindingDrawerKind, "other">, string> = {
  vulnerability: "Vulnerability",
  misconfiguration: "Misconfiguration",
  secret: "Secret",
  pii: "Sensitive data",
  identity: "Identity",
};

type HeadingInput = EnrichedVuln & { lane_evidence?: LaneEvidence | undefined };

function firstLine(text: string | undefined): string {
  return (text ?? "").split(/\r?\n/).map((line) => line.trim()).find(Boolean) ?? "";
}

function findingKind(vuln: HeadingInput, id: string): FindingDrawerKind {
  const cls = vuln.finding_class;
  if (cls && cls !== "unclassified") return cls;
  if (VULNERABILITY_TYPES.has((vuln.finding_type ?? "").toLowerCase()) || ADVISORY_ID.test(id)) return "vulnerability";
  return "other";
}

function packageLabel(vuln: HeadingInput): string {
  const pkg = vuln.packages[0]?.trim() ?? "";
  if (!pkg || pkg === PLACEHOLDER_PACKAGE) return "";
  const multiVersion = Math.max(vuln.package_version_count ?? 0, vuln.package_versions?.length ?? 0) > 1;
  if (multiVersion) return packageVersionLabel(vuln);
  const version = vuln.current_version?.trim();
  const name = version && pkg.endsWith(`@${version}`) ? pkg.slice(0, -(version.length + 1)) : pkg;
  return version ? `${name} ${version}` : name;
}

/** Drawer title and type line. Never invents a package, rule or type the finding does not carry. */
export function findingDrawerHeading(vuln: HeadingInput): FindingDrawerHeading {
  const id = (vuln.id ?? "").trim();
  const kind = findingKind(vuln, id);
  const advisory = ADVISORY_ID.test(id) ? id : "";
  const rule = vuln.lane_evidence?.rule?.trim() ?? "";
  const pkg = packageLabel(vuln);
  const typeLabel = kind === "other" ? (vuln.finding_type ? humanizeEnum(vuln.finding_type) : "Finding") : KIND_LABEL[kind];

  let title: string;
  if (kind === "vulnerability" && pkg) title = `Vulnerable package: ${pkg}`;
  else if (id && !advisory) title = id;
  else if (pkg && vuln.finding_type) title = `${pkg}: ${humanizeEnum(vuln.finding_type)}`;
  else title = firstLine(vuln.summary ?? vuln.description) || id;

  const reference = advisory || rule || (id && id !== title ? id : "");
  return { title, typeLine: reference && reference !== title ? `${typeLabel} · ${reference}` : typeLabel, kind };
}

type AssetInput = Pick<EnrichedVuln, "packages" | "agents" | "current_version" | "package_versions" | "package_version_count"> & {
  lane_evidence?: LaneEvidence | undefined;
};

/** The affected asset in words; null when the finding names none. */
export function findingAssetName(vuln: AssetInput): string | null {
  const pkg = vuln.packages.find((name) => name && name !== PLACEHOLDER_PACKAGE);
  const multiVersion = Math.max(vuln.package_version_count ?? 0, vuln.package_versions?.length ?? 0) > 1;
  if (pkg && multiVersion) return packageVersionLabel(vuln);
  if (pkg) return `${pkg}${vuln.current_version && !pkg.includes("@") ? `@${vuln.current_version}` : ""}`;
  const resource = vuln.lane_evidence?.resource?.trim();
  if (resource && resource !== "Unavailable") return resource;
  return vuln.agents[0] || null;
}
