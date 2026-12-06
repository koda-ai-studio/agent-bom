import type { components } from "./api-schema.generated";
import { get } from "./api-transport";

export type CryptoAssetPage = components["schemas"]["CryptoAssetPageResponse"];
export type CryptoAssetRow = components["schemas"]["CryptoAssetRow"];

export const CRYPTO_PAGE_SIZE = 50;

export const CRYPTO_CLASS_LABELS: Record<string, string> = {
  "weak-now": "Weak now",
  "vulnerable-to-quantum": "Quantum-vulnerable",
  hybrid: "Hybrid",
  "pq-ready": "Post-quantum ready",
  "not-affected": "Not affected",
  "non-security-use": "Non-security use",
};

export const CRYPTO_FAMILY_LABELS: Record<string, string> = {
  rsa: "RSA",
  ecc: "ECC (ECDSA, ECDH, EdDSA)",
  dh: "Diffie-Hellman",
  dsa: "DSA",
  hash: "Hashes",
  symmetric: "Symmetric ciphers",
  pq: "Post-quantum",
  protocol: "TLS / SSL",
  other: "Other",
};

/** URL keys of the Cryptography tab; prefixed so they never collide with the asset tab's own filters. */
export const CRYPTO_URL_KEYS = {
  q: "crypto_q",
  cryptoClass: "crypto_class",
  cryptoFamily: "crypto_family",
  agent: "crypto_agent",
  server: "crypto_server",
  page: "crypto_page",
} as const;

export type CryptoFilterKey = keyof typeof CRYPTO_URL_KEYS;
export type CryptoFilters = Record<Exclude<CryptoFilterKey, "page">, string> & { page: number };

export function readCryptoFilters(params: URLSearchParams): CryptoFilters {
  const page = Number(params.get(CRYPTO_URL_KEYS.page) ?? "1");
  return {
    q: params.get(CRYPTO_URL_KEYS.q) ?? "",
    cryptoClass: params.get(CRYPTO_URL_KEYS.cryptoClass) ?? "",
    cryptoFamily: params.get(CRYPTO_URL_KEYS.cryptoFamily) ?? "",
    agent: params.get(CRYPTO_URL_KEYS.agent) ?? "",
    server: params.get(CRYPTO_URL_KEYS.server) ?? "",
    page: Number.isFinite(page) && page > 0 ? Math.floor(page) : 1,
  };
}

/** Next URL query after setting one filter; any filter change returns to page one. */
export function withCryptoFilter(params: URLSearchParams, key: CryptoFilterKey, value: string): string {
  const next = new URLSearchParams(params.toString());
  if (key !== "page") next.delete(CRYPTO_URL_KEYS.page);
  if (value && !(key === "page" && value === "1")) next.set(CRYPTO_URL_KEYS[key], value);
  else next.delete(CRYPTO_URL_KEYS[key]);
  return next.toString();
}

export function withoutCryptoFilters(params: URLSearchParams): string {
  const next = new URLSearchParams(params.toString());
  for (const key of Object.values(CRYPTO_URL_KEYS)) next.delete(key);
  return next.toString();
}

export function cryptoAssetsPath(filters: CryptoFilters): string {
  const query = new URLSearchParams({ limit: String(CRYPTO_PAGE_SIZE), offset: String((filters.page - 1) * CRYPTO_PAGE_SIZE) });
  const pairs: [string, string][] = [
    ["q", filters.q.trim()],
    ["crypto_class", filters.cryptoClass],
    ["crypto_family", filters.cryptoFamily],
    ["agent", filters.agent],
    ["server", filters.server],
  ];
  for (const [key, value] of pairs) if (value) query.set(key, value);
  return `/v1/findings/crypto-assets?${query}`;
}

export function fetchCryptoAssets(filters: CryptoFilters, signal?: AbortSignal): Promise<CryptoAssetPage> {
  return get<CryptoAssetPage>(cryptoAssetsPath(filters), signal ? { signal } : {});
}

export function cryptoAssetLocation(row: Pick<CryptoAssetRow, "file" | "line">): string {
  return row.line ? `${row.file}:${row.line}` : row.file;
}

export function cryptoAssetTypeLine(row: CryptoAssetRow): string {
  const kind = row.material_type ? row.material_type.replace(/-/g, " ") : row.asset_type.replace(/-/g, " ");
  return [kind, row.primitive, row.language].filter(Boolean).join(" · ");
}

export function cryptoFindingHref(row: CryptoAssetRow): string | null {
  if (!row.occurrence_id) return null;
  const query = new URLSearchParams({ lane: "crypto", q: row.file, finding: row.occurrence_id });
  return `/findings?${query}`;
}
