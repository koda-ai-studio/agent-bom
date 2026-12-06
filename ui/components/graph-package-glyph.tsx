"use client";

import { useState, type ReactNode } from "react";
import { ASSET_BASE } from "@/lib/asset-base";

const ECOSYSTEM_MARKS = new Map<string, { asset: string; label: string; monochrome: boolean; brand?: string }>([
  ["pypi", { asset: "python", label: "Python package", monochrome: false }],
  ["npm", { asset: "npm", label: "npm package", monochrome: true, brand: "--graph-brand-npm" }],
  ["golang", { asset: "go", label: "Go package", monochrome: true }],
  ["cargo", { asset: "rust", label: "Rust package", monochrome: true }],
  ["nuget", { asset: "nuget", label: "NuGet package", monochrome: true }],
  ["gem", { asset: "rubygems", label: "RubyGems package", monochrome: true }],
  ["composer", { asset: "packagist", label: "Packagist package", monochrome: true }],
]);

/** Recorded ecosystem only; the separate badge retains the registry name. */
export function GraphPackageGlyph({ ecosystem, fallback }: {
  ecosystem?: string | undefined;
  fallback: ReactNode;
}) {
  const [failedAsset, setFailedAsset] = useState<string | null>(null);
  const mark = ECOSYSTEM_MARKS.get(ecosystem ?? "");
  if (!mark || failedAsset === mark.asset) return fallback;
  const size = "var(--graph-node-icon-size, 32px)";
  // A one-colour registry mark is drawn in that registry's own brand colour, from the same bundled asset.
  if (mark.brand) {
    const url = `url(${ASSET_BASE}/logos/${mark.asset}.svg)`;
    return <span role="img" aria-label={mark.label} data-brand-mark={mark.asset} className="inline-block h-8 w-8"
      style={{ width: size, height: size, backgroundColor: `var(${mark.brand})`, maskImage: url, WebkitMaskImage: url, maskSize: "contain", WebkitMaskSize: "contain", maskRepeat: "no-repeat", WebkitMaskRepeat: "no-repeat", maskPosition: "center", WebkitMaskPosition: "center" }} />;
  }
  // Attributed marks are bundled locally; rendering makes no registry request.
  // eslint-disable-next-line @next/next/no-img-element
  return <img src={`${ASSET_BASE}/logos/${mark.asset}.svg`} alt={mark.label}
    style={{ width: size, height: size }}
    className={`h-8 w-8 object-contain${mark.monochrome ? " dark:invert" : ""}`} onError={() => setFailedAsset(mark.asset)} />;
}
