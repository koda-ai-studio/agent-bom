import { expect, type Page, type TestInfo } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { createRequire } from "node:module";
import { writeFile } from "node:fs/promises";
import { routeBatches, routeBaseline } from "./fixtures/route-catalog";

const resolveModule = createRequire(`${__dirname}/../package.json`);

// Allow test-only axe instrumentation without weakening the shipped CSP.
test.use({ bypassCSP: true });

const batches = routeBatches();

function audit(theme: string, batch: number) {
  return async ({page}: {page: Page}, testInfo: TestInfo) => {
    test.setTimeout(300_000);
    await routeBaseline(page);
    await page.routeWebSocket("**/ws/proxy/metrics", () => {});
    await page.addInitScript((value) => localStorage.setItem("agent-bom-theme", value), theme);
    const errors: string[] = [];
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => {
      if (message.type() !== "error") return;
      const expectedFixtureFailure = message.location().url.includes("/v1/") && message.text().includes("503");
      if (!expectedFixtureFailure) errors.push(message.text());
    });
    const receipts = [];
    for (const route of batches[batch]!) {
      const response = await page.goto(route, { waitUntil: "networkidle" });
      expect(response?.status(), `${route} must render its application route`).toBeLessThan(400);
      await expect(page.locator("#main-content")).toBeVisible();
      await expect(page.getByText("Application error", { exact: false })).toHaveCount(0);
      await page.addScriptTag({ path: resolveModule.resolve("axe-core/axe.min.js") });
      const result = await page.evaluate(async () => {
        const axe = (window as unknown as { axe: typeof import("axe-core") }).axe;
        const result = await axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } });
        return result.violations.filter(item => item.impact === "critical" || item.impact === "serious");
      });
      receipts.push({ route, violations: result.map(item => ({ id: item.id, impact: item.impact, description: item.description, nodes: item.nodes.map(node => ({ target: node.target, summary: node.failureSummary })) })) });
    }
    await writeFile(testInfo.outputPath(`axe-${theme}-${batch}.json`), JSON.stringify({ theme, scope: "catalog routes with unavailable data fixture", errors, receipts }, null, 2));
    await page.screenshot({ path: testInfo.outputPath(`catalog-${theme}-${batch}.png`), fullPage: true });
    expect(errors).toEqual([]);
    expect(receipts.filter(item => item.violations.length)).toEqual([]);
  };
}

// The shard selector uses file:line. Separate declarations let workers split
// the entire catalog while keeping the two themes of each batch together.
for (const theme of ["light", "dark"]) {
  const title = `no serious or critical axe violations in ${theme} · catalog batch`;
  test(`${title} 1`, audit(theme, 0));
  test(`${title} 2`, audit(theme, 1));
  test(`${title} 3`, audit(theme, 2));
  test(`${title} 4`, audit(theme, 3));
  test(`${title} 5`, audit(theme, 4));
  test(`${title} 6`, audit(theme, 5));
  test(`${title} 7`, audit(theme, 6));
  test(`${title} 8`, audit(theme, 7));
}
