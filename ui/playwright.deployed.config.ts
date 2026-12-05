import { defineConfig, devices } from "@playwright/test";

/**
 * Browser checks against an already-deployed stack (Docker Compose or Helm),
 * driven by the qualification deploy lane. Nothing here starts a server.
 *
 *   AGENT_BOM_SMOKE_BASE_URL=http://127.0.0.1:3000 \
 *   [AGENT_BOM_SMOKE_API_KEY=<key>] \
 *   npx playwright test --config playwright.deployed.config.ts
 */
const baseURL = process.env.AGENT_BOM_SMOKE_BASE_URL ?? "";

export default defineConfig({
  testDir: "./e2e-deployed",
  outputDir: process.env.AGENT_BOM_SMOKE_OUTPUT_DIR || "test-results/deployed",
  timeout: 120_000,
  retries: 0,
  workers: 1,
  expect: { timeout: 30_000 },
  reporter: [["list"]],
  use: { baseURL, trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
