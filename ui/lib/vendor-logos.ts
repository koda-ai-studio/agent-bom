import { ASSET_BASE } from "@/lib/asset-base";
/**
 * Vendor brand marks shipped under `public/logos/`. `vendorLogo(provider)`
 * resolves a provider/account string to its SVG path (served from the app
 * root) or null. Do not derive an asset URL from untrusted provider text.
 */

export type VendorId = "aws" | "gcp" | "azure" | "snowflake" | "github" | "claude" | "cursor";

/** Common provider aliases normalize onto a canonical VendorId. */
const ALIASES: Record<string, VendorId> = {
  aws: "aws",
  "amazon": "aws",
  "amazon web services": "aws",
  gcp: "gcp",
  google: "gcp",
  "google cloud": "gcp",
  "google cloud platform": "gcp",
  azure: "azure",
  microsoft: "azure",
  "microsoft azure": "azure",
  snowflake: "snowflake",
  github: "github",
  "github actions": "github",
  claude: "claude",
  anthropic: "claude",
  cursor: "cursor",
};

/** Resolve a provider/account label to its brand-mark path, or null. */
export function vendorLogo(provider: string | null | undefined): string | null {
  if (!provider) return null;
  const key = provider.trim().toLowerCase();
  const id = Object.hasOwn(ALIASES, key) && ALIASES[key];
  return id ? `${ASSET_BASE}/logos/${id}.svg` : null;
}
