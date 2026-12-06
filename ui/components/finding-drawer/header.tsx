import { severityColor, severityText } from "@/lib/api";
import { assetKindIcon, type AssetKind } from "@/lib/asset-icon-registry";
import type { FindingDrawerKind } from "@/lib/finding-drawer-heading";
import type { EnrichedVuln } from "@/lib/findings-view";

/** Finding types resolve their glyph through the shared asset icon registry. */
const KIND_REGISTRY_KIND: Record<FindingDrawerKind, AssetKind> = {
  vulnerability: "vulnerability",
  misconfiguration: "misconfiguration",
  secret: "credential",
  pii: "dataset",
  identity: "service_account",
  other: "misconfiguration",
};

const SEVERITY_TINT: Record<string, string> = {
  critical: "bg-[color:var(--severity-critical-bg)] border-[color:var(--severity-critical-border)] text-[color:var(--severity-critical)]",
  high: "bg-[color:var(--severity-high-bg)] border-[color:var(--severity-high-border)] text-[color:var(--severity-high)]",
  medium: "bg-[color:var(--severity-medium-bg)] border-[color:var(--severity-medium-border)] text-[color:var(--severity-medium)]",
  low: "bg-[color:var(--severity-low-bg)] border-[color:var(--severity-low-border)] text-[color:var(--severity-low)]",
};
const NEUTRAL_TINT = "bg-[color:var(--surface-muted)] border-[color:var(--border-subtle)] text-[color:var(--text-secondary)]";

/** Finding-type mark in a soft square tinted by severity. */
export function FindingTypeIcon({ kind, severity }: { kind: FindingDrawerKind; severity: string }) {
  const Icon = assetKindIcon(KIND_REGISTRY_KIND[kind]);
  return (
    <span
      data-testid="finding-type-icon"
      aria-hidden="true"
      className={`mt-0.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${SEVERITY_TINT[severity.toLowerCase()] ?? NEUTRAL_TINT}`}
    >
      <Icon className="h-[18px] w-[18px]" />
    </span>
  );
}

export function FindingSeverityChip({ vuln }: { vuln: EnrichedVuln }) {
  return (
    <span
      data-testid="finding-severity-chip"
      className={`rounded-full border px-2.5 py-1 text-xs font-medium uppercase tracking-wide ${severityColor(vuln.severity)}`}
    >
      {severityText(vuln.severity, vuln)}
    </span>
  );
}
