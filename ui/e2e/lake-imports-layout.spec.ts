import { expect, type Page } from "@playwright/test";
import { routeConnections } from "./helpers/connections-routes";
import { test } from "./helpers/playwright-test";

const fitsViewport = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);

for (const theme of ["light", "dark"] as const) {
  for (const width of [1280, 1440, 1512]) {
    test(`lake imports stay inside the viewport ${theme} ${width}`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
      await routeConnections(page);
      await page.goto("/connections?tab=imports");
      const steps = page.getByRole("list", { name: "Lake activation steps" });
      await expect(steps.getByText("agent-bom ingest lake-sample --directory lake-pilot", { exact: true })).toBeVisible();
      await expect.poll(() => fitsViewport(page)).toBe(true);

      const items = steps.getByRole("listitem");
      await expect(items).toHaveCount(3);
      const boxes = await Promise.all([0, 1, 2].map(index => items.nth(index).boundingBox()));
      expect(new Set(boxes.map(box => Math.round(box!.y))).size).toBe(1);
      const section = await page.getByRole("region", { name: /lake export/i }).boundingBox();
      for (const box of boxes) expect(box!.x + box!.width).toBeLessThanOrEqual(section!.x + section!.width + 1);
      await expect(page.locator("details[open]")).toHaveCount(0);
      await page.screenshot({ path: testInfo.outputPath(`lake-sample-${theme}-${width}.png`), fullPage: true });

      await page.getByRole("button", { name: "Use your export" }).click();
      await expect(steps.getByText("agent-bom ingest lake findings.json --mapping mapping.json -o preview-report.json", { exact: true })).toBeVisible();
      await expect.poll(() => fitsViewport(page)).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`lake-export-${theme}-${width}.png`), fullPage: true });
    });
  }
}

test("lake import steps stack on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await routeConnections(page);
  await page.goto("/connections?tab=imports");
  const items = page.getByRole("list", { name: "Lake activation steps" }).getByRole("listitem");
  await expect(items).toHaveCount(3);
  const [first, second] = await Promise.all([items.nth(0).boundingBox(), items.nth(1).boundingBox()]);
  expect(second!.y).toBeGreaterThanOrEqual(first!.y + first!.height);
  await expect.poll(() => fitsViewport(page)).toBe(true);
});
