import { expect } from "@playwright/test";
import { routeConnections } from "./helpers/connections-routes";
import { test } from "./helpers/playwright-test";

// Screenshot-only spec for the cloud connections plane.

test("captures connections page and wizard", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await routeConnections(page);

  await page.goto("/connections");
  await page.waitForLoadState("networkidle");
  // Established estates open their recorded sources first.
  await expect(page.getByRole("heading", { name: "Connections" })).toBeVisible();
  await expect(page.getByRole("tab", { name: /Sources/ })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("tab", { name: /Add source/ }).click();
  await expect(page.getByRole("button", { name: "Connect Amazon Web Services" })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("connections-page.png"), fullPage: true });
  // Also write a stable copy under the worktree for reporting.
  await page.screenshot({ path: ".screenshots/connections-page.png", fullPage: true });

  // Sources segment shows the unified table merging cloud connections + sources.
  await page.getByRole("tab", { name: /Sources/ }).click();
  await expect(page.getByText("Production account")).toBeVisible();
  await expect(page.getByText("Staging account")).toBeVisible();
  await page.screenshot({ path: ".screenshots/connections-sources.png", fullPage: true });

  // Open the wizard and walk to the details step.
  await page.getByRole("button", { name: "Add cloud account" }).click();
  const dialog = page.getByRole("dialog", { name: "Add cloud account" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Next", exact: true }).click();
  const setupExternalId = (await dialog.getByTestId("wizard-external-id").textContent())?.trim();
  expect(setupExternalId).toMatch(/^[a-f0-9]{32}$/);
  await dialog.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByText("Read-only connection · step 3 of 4")).toBeVisible();
  await dialog.getByPlaceholder("Production account").fill("Production account");
  await dialog.getByPlaceholder(/arn:aws:iam/).fill("arn:aws:iam::123456789012:role/agent-bom-readonly");
  await expect(dialog.getByTestId("wizard-external-id-details")).toHaveText(setupExternalId!);
  await dialog.getByPlaceholder("us-east-1, us-west-2").fill("us-east-1, us-west-2");
  await expect(dialog.getByText("A display name is required.")).toHaveCount(0);
  await page.screenshot({ path: ".screenshots/connections-wizard.png" });
});

for (const theme of ["light", "dark"] as const) {
  for (const width of [1440, 390]) {
    test(`source-first workspace and readable catalog ${theme} ${width}`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      await page.addInitScript((value) => localStorage.setItem("agent-bom-theme", value), theme);
      await routeConnections(page);
      await page.goto("/connections");
      const sourcesTab = page.getByRole("tab", { name: /Sources/ });
      await expect(sourcesTab).toHaveAttribute("aria-selected", "true");
      await expect(page.getByRole("table")).toBeVisible();
      await expect(page.getByText("Production account", { exact: true })).toBeVisible();
      const table = await page.getByRole("table").boundingBox();
      expect(table!.y).toBeLessThan(width === 390 ? 760 : 620);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`source-workspace-${theme}-${width}.png`), fullPage: true });
      const connectionButton = page.getByRole("button", { name: "Production account", exact: true });
      await connectionButton.click();
      const drawer = page.getByRole("dialog", { name: "Production account" });
      await expect(drawer.getByRole("region", { name: "Recorded connection configuration" })).toBeVisible();
      await expect(drawer.getByText("AWS AssumeRole", { exact: true })).toBeVisible();
      await expect(drawer.getByText("Every 60 minutes", { exact: true })).toBeVisible();
      await drawer.getByText("Capability evidence", { exact: true }).click();
      await expect(drawer.getByText("Not reported by this connection record", { exact: true })).toBeVisible();
      await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
      // The slide-over can still be entering when the font-size reflow runs.
      // Keep the overflow check, but let the transform settle before measuring.
      await expect.poll(() => drawer.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
      const titleBounds = await drawer.getByRole("heading", { name: "Production account", exact: true }).boundingBox();
      const drawerBounds = await drawer.locator("aside").boundingBox();
      expect(titleBounds!.width).toBeGreaterThan(drawerBounds!.width * 0.6);
      expect(titleBounds!.height).toBeLessThan(120);
      await page.screenshot({ path: testInfo.outputPath(`connection-evidence-${theme}-${width}.png`), fullPage: true });
      await page.keyboard.press("Escape");
      await expect(drawer).toHaveCount(0);
      await expect(connectionButton).toBeFocused();
      await page.evaluate(() => { document.documentElement.style.fontSize = ""; });
      await sourcesTab.focus();
      await page.keyboard.press("Home");
      await expect(sourcesTab).toBeFocused();
      await page.keyboard.press("ArrowRight");
      const addTab = page.getByRole("tab", { name: /Add source/ });
      await expect(addTab).toHaveAttribute("aria-selected", "true");
      await expect(addTab).toBeFocused();
      await expect(page.getByRole("button", { name: "Connect Amazon Web Services" })).toBeVisible();
      const label = page.getByText("Amazon Web Services", { exact: true });
      expect(await label.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`source-catalog-${theme}-${width}.png`), fullPage: true });
      await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    });
  }
}

for (const theme of ["light", "dark"] as const) {
  for (const width of [1440, 390]) {
    for (const provider of ["gcp", "snowflake"] as const) test(`advertised ${provider} workload binding wizard ${theme} ${width}`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      await page.addInitScript((value) => localStorage.setItem("agent-bom-theme", value), theme);
      await routeConnections(page);
      await page.route("**/v1/cloud/connections", route => route.fulfill({ json: {
        connections: [], count: 0, workload_auth_modes: { [provider]: ["workload_identity"] },
      } }));
      await page.goto("/connections");
      await page.getByRole("button", { name: "Add cloud account" }).click();
      const wizard = page.getByRole("dialog", { name: "Add cloud account" });
      await wizard.getByRole("button", { name: provider === "gcp" ? /Google Cloud/ : /Snowflake/ }).click();
      await expect(wizard.getByRole("combobox", { name: "Authentication method" })).toHaveValue("workload_identity");
      await wizard.getByRole("button", { name: "Next", exact: true }).click();
      await expect(wizard.getByText("Operator-managed workload binding")).toBeVisible();
      await wizard.getByRole("button", { name: "Next", exact: true }).click();
      await wizard.getByPlaceholder("Production account").fill("Bound GCP account");
      if (provider === "gcp") {
        await wizard.getByLabel("Service account email").fill("agent-bom@project.iam.gserviceaccount.com");
        await wizard.getByLabel("Project ID").fill("project");
      } else {
        await wizard.getByLabel("Account", { exact: true }).fill("account-a");
        for (const label of ["User", "Role", "Warehouse"]) await expect(wizard.getByLabel(label, { exact: true })).toHaveCount(0);
      }
      await wizard.getByLabel("Operator binding ID", { exact: true }).fill("readonly-prod");
      await expect(wizard.locator('input[type="password"], textarea')).toHaveCount(0);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`workload-binding-${provider}-${theme}-${width}.png`), fullPage: true });
      await page.keyboard.press("Escape");
      await expect(wizard).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Add cloud account" })).toBeFocused();
    });
  }
}

for (const theme of ["light", "dark"] as const) {
  for (const width of [1440, 390]) {
    test(`Databricks scoped workspace setup ${theme} ${width}`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
      await routeConnections(page);
      await page.goto("/connections");
      await page.getByRole("button", { name: "Add cloud account" }).click();
      const wizard = page.getByRole("dialog", { name: "Add cloud account" });
      await wizard.getByRole("button", { name: /Databricks/ }).click();
      await wizard.getByRole("button", { name: "Next", exact: true }).click();
      await expect(wizard.getByText("Verify your connection", { exact: true })).toBeVisible();
      await expect(wizard.getByRole("button", { name: "Terraform", exact: true })).toHaveCount(0);
      await wizard.getByRole("button", { name: "Next", exact: true }).click();
      await wizard.getByPlaceholder("Production account").fill("Analytics workspace");
      await wizard.getByLabel("Workspace URL", { exact: true }).fill("https://example.cloud.databricks.com");
      await wizard.getByLabel("Workspace token", { exact: true }).fill("synthetic-browser-token");
      await expect(wizard.getByTestId("wizard-scan-mode-continuous")).toBeDisabled();
      await expect(wizard.getByText(/This provider supports full scans only/)).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`databricks-${theme}-${width}.png`), fullPage: true });
    });
  }
}

for (const theme of ["light", "dark"] as const) {
  for (const width of [1440, 390]) {
    for (const [provider, multiple, single] of [
      ["Microsoft Azure", "Discovered subscriptions", "Single subscription"],
      ["Google Cloud", "Discovered organization projects", "Single project"],
    ] as const) {
      test(`organization setup ${provider} ${theme} ${width}`, async ({ page }, testInfo) => {
        await page.setViewportSize({ width, height: 900 });
        await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
        await routeConnections(page);
        await page.goto("/connections");
        await page.getByRole("button", { name: "Add cloud account", exact: true }).click();
        const wizard = page.getByRole("dialog", { name: "Add cloud account" });
        await wizard.getByRole("button", { name: new RegExp(provider) }).click();
        await wizard.getByRole("button", { name: "Next", exact: true }).click();
        await expect(wizard.getByRole("button", { name: single, exact: true })).toHaveAttribute("aria-pressed", "true");
        await wizard.getByRole("button", { name: multiple, exact: true }).click();
        await expect(wizard.getByRole("region", { name: "Organization setup" })).toBeVisible();
        await expect(wizard.getByText(/creating this connection does not grant access/)).toBeVisible();
        await wizard.getByRole("button", { name: "Next", exact: true }).scrollIntoViewIfNeeded();
        await expect(wizard.getByRole("button", { name: "Next", exact: true })).toBeInViewport();
        await expect.poll(() => wizard.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
        await page.screenshot({ path: testInfo.outputPath(`organization-${provider}-${theme}-${width}.png`), fullPage: true });
        await wizard.getByRole("button", { name: "Next", exact: true }).click();
        await wizard.getByRole("button", { name: "Create connection", exact: true }).click();
        await expect(wizard.getByText("A display name is required.")).toBeVisible();
      });
    }
  }
}
