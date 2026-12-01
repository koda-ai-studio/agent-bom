import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";

const labels = [
  ["demo", "/?capture=1", /^Demo/],
  ["reference lab", "/?capture=1&scan=reference-evidence-correlation-v1", /^(Reference )?lab/i],
] as const;

for (const [name, url, text] of labels) {
  test(`phone header keeps the brand and every control on screen with the ${name} label`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.route("**/v1/**", (route) => route.fulfill({ json: {} }));
    await page.route("**/health", (route) => route.fulfill({ json: { status: "ok", version: "1.0.0" } }));
    await page.goto(url);
    const label = page.locator("#demo-estate-watermark");
    await expect(label).toBeVisible();
    await expect(label.locator("span:visible")).toHaveText(text);
    // A label that does not fit swaps to a shorter one; it never clips mid-word.
    expect(await label.evaluate((element) => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
    const controls = [
      page.getByRole("link", { name: "agent-bom", exact: true }),
      label,
      page.getByRole("button", { name: "Search pages", exact: true }),
      page.getByRole("button", { name: /Switch to .* theme/ }),
      page.locator("header summary[aria-label^='Account menu:']"),
      page.getByRole("button", { name: "Open navigation menu" }),
      page.locator("header summary[aria-label^='Control plane']"),
    ];
    for (const control of controls) {
      const bounds = await control.boundingBox();
      expect(bounds).not.toBeNull();
      expect(bounds!.x).toBeGreaterThanOrEqual(0);
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(390);
    }
    // Phones show the short release version; the full label stays in the accessible name and popover.
    await expect(page.locator("header summary[aria-label^='Control plane'] span:visible")).toHaveText(["", "v1.0.0"]);
    const mark = await page.getByRole("link", { name: "agent-bom", exact: true }).boundingBox();
    expect(mark!.width).toBeGreaterThanOrEqual(36);
    await page.getByRole("banner").screenshot({ path: test.info().outputPath(`header-${name.replace(" ", "-")}-390.png`) });
  });
}
