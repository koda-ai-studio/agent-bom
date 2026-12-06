"use client";

import { QuietDash } from "@/components/findings/quiet-dash";
import { ASSET_BASE } from "@/lib/asset-base";
import { assetKind, assetKindIcon, type AssetKind, type EntityIcon } from "@/lib/asset-icon-registry";
import { entityNames } from "@/lib/entity-names";
import { findingAssetName } from "@/lib/finding-drawer-heading";
import { findingAssetKind } from "@/lib/finding-exposure";
import { findingHolder } from "@/lib/finding-holder";
import type { EnrichedVuln } from "@/lib/findings-view";

const PLACEHOLDER_PACKAGE = "asset";
/** Names spelled out in the chip label; the drawer lists every one. */
const LABEL_NAMES = 25;
const NO_ASSET = "No package, agent or MCP server is recorded for this finding";

const KIND_BY_LABEL: Record<string, AssetKind> = {
  "Package": "package",
  "Package in container image": "package",
  "MCP server": "mcp_server",
  "Agent": "agent",
  "Container image": "image",
  "Cloud resource": "cloud_resource",
};

function kindIcon(label: string, vuln: EnrichedVuln): EntityIcon {
  return assetKindIcon(KIND_BY_LABEL[label] ?? assetKind({ entityType: vuln.entity_type ?? vuln.asset_type }));
}

type AssetInput = EnrichedVuln & { lane_evidence?: { resource?: string | undefined } | undefined };

export interface FindingAssetSummary {
  name: string;
  kind: string;
  /** The recorded identifier the name was built from; the findings search key. */
  query: string;
  /** Every other package, agent and MCP server the finding records, primary excluded. */
  rest: string[];
}

/** The primary asset plus everything else the finding records; null when it names nothing. */
export function findingAssetSummary(vuln: AssetInput): FindingAssetSummary | null {
  const servers = entityNames(vuln.affected_servers);
  const named = findingAssetName(vuln);
  const name = named ?? servers[0] ?? null;
  if (!name) return null;
  const primaryPackage = vuln.packages.find((pkg) => pkg && pkg !== PLACEHOLDER_PACKAGE);
  const resource = vuln.lane_evidence?.resource?.trim();
  const primaryRaw = primaryPackage ?? (resource && resource !== "Unavailable" ? resource : undefined) ?? vuln.agents[0] ?? servers[0];
  const others = [
    ...vuln.packages.filter((pkg) => pkg && pkg !== PLACEHOLDER_PACKAGE),
    ...vuln.agents,
    ...servers,
  ].filter((value) => value && value !== primaryRaw && value !== name);
  const kind = named ? findingAssetKind(vuln) : "MCP server";
  return { name, kind, query: primaryRaw ?? name, rest: [...new Set(others)] };
}

export function moreAffectedLabel(rest: string[]): string {
  const shown = rest.slice(0, LABEL_NAMES).join(", ");
  const hidden = rest.length - LABEL_NAMES;
  return `${rest.length} more affected: ${shown}${hidden > 0 ? ` and ${hidden} more in the finding details` : ""}`;
}

/**
 * One line: the primary asset with its type icon, truncated, plus a "+N"
 * chip for every other recorded asset. The chip names them and opens the
 * drawer, which lists them all.
 */
export function FindingAssetCell({ vuln, onSelect }: { vuln: EnrichedVuln; onSelect: () => void }) {
  const summary = findingAssetSummary(vuln);
  if (!summary) return <span data-testid="finding-asset-cell"><QuietDash reason={NO_ASSET} /></span>;
  const Icon = kindIcon(summary.kind, vuln);
  const holder = findingHolder(vuln);
  const title = [`${summary.kind}: ${summary.name}`, holder.kind === "reacher" || holder.kind === "none" ? holder.label : ""].filter(Boolean).join("\n");
  const label = summary.rest.length ? moreAffectedLabel(summary.rest) : "";
  return (
    <span data-testid="finding-asset-cell" className="flex min-w-0 items-center gap-1.5 text-xs">
      <span className="sr-only">{summary.kind}: </span>
      <span aria-hidden="true" className="shrink-0 text-ink-tertiary"><Icon className="h-3.5 w-3.5" /></span>
      <a data-testid="finding-asset-name" href={`${ASSET_BASE}/findings?q=${encodeURIComponent(summary.query)}`} onClick={(event) => event.stopPropagation()} title={title}
        className="min-w-0 truncate font-mono text-ink-secondary underline decoration-dotted underline-offset-2 transition hover:text-foreground">{summary.name}</a>
      {summary.rest.length ? (
        <button
          type="button"
          aria-label={label}
          title={label}
          onClick={(event) => { event.stopPropagation(); onSelect(); }}
          className="shrink-0 rounded-full border border-outline bg-surface px-1.5 py-px text-[11px] font-medium text-ink-secondary transition hover:border-outline-strong hover:text-foreground"
        >
          +{summary.rest.length}
        </button>
      ) : null}
    </span>
  );
}
