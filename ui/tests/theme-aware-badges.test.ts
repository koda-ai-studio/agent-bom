import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const HUES = "emerald|green|red|rose|amber|yellow|orange|blue|sky|cyan|purple|violet|indigo";
const DARK_ONLY = new RegExp(`(?<![:\\w-])bg-(?:${HUES})-950(?:/\\d+)?(?![\\w/])`);
const PALE_TEXT = new RegExp(`(?<![:\\w-])text-(?:${HUES})-(?:200|300|400)(?![\\w/])`);
const SMALL_TEXT = /text-\[(?:8|9|10)(?:\.\d+)?px\]/;
const root = process.cwd();

function sources(dir: string): string[] {
  return readdirSync(join(root, dir), { recursive: true, encoding: "utf8" })
    .filter((name) => name.endsWith(".tsx"))
    .map((name) => join(dir, name));
}

function offending(files: string[], pattern: RegExp): string[] {
  return files.flatMap((file) =>
    readFileSync(join(root, file), "utf8").split("\n")
      .flatMap((line, index) => (pattern.test(line) ? [`${file}:${index + 1}`] : [])));
}

describe("readable in both themes", () => {
  it("never paints a near-black fill without limiting it to the dark theme", () => {
    expect(offending([...sources("app"), ...sources("components")], DARK_ONLY)).toEqual([]);
  });

  it("uses theme tokens, not pale hues, for coloured text on the list and runtime pages", () => {
    expect(offending(["app/remediation/page.tsx", "app/fleet/page.tsx", "app/gateway/GatewayDashboard.tsx", "app/proxy/ProxyDashboard.tsx"], PALE_TEXT)).toEqual([]);
  });

  it("keeps text on the main list and runtime pages at 11px or larger", () => {
    const files = [
      "app/remediation/page.tsx", "app/fleet/page.tsx", "app/gateway/GatewayDashboard.tsx", "app/proxy/ProxyDashboard.tsx",
      "components/remediation-mobile-cards.tsx", ...sources("components/findings"),
    ];
    expect(offending(files, SMALL_TEXT)).toEqual([]);
  });
});
