import { randomBytes } from "node:crypto";

import { expect, request as playwrightRequest, test, type APIRequestContext, type Page } from "@playwright/test";

/**
 * Sign-in smoke against a deployed stack, through the UI origin only (the UI
 * server or ingress forwards /v1 to the API), the way a browser user reaches it.
 *
 * With AGENT_BOM_SMOKE_API_KEY (Helm pilot: a seeded API key) the browser signs
 * in at /login, sees its own data, keeps the session across a reload, signs out,
 * and the revoked session cookie no longer reads anything.
 *
 * Without it (the loopback Compose pilot, documented as no-auth) the browser
 * opens the dashboard directly, sees its data across a reload, and the account
 * menu says authentication is disabled and offers no sign-out.
 */
const BASE_URL = process.env.AGENT_BOM_SMOKE_BASE_URL ?? "";
const API_KEY = process.env.AGENT_BOM_SMOKE_API_KEY ?? "";

test.skip(!BASE_URL, "Set AGENT_BOM_SMOKE_BASE_URL to the deployed UI origin");

const SESSION_COOKIE = "agent_bom_session";

function seedReport(agentName: string) {
  return {
    scan_id: `browser-smoke-${agentName}`,
    source_id: "browser-smoke",
    agents: [
      {
        name: agentName,
        type: "custom",
        mcp_servers: [
          {
            name: `${agentName}-server`,
            command: "node",
            packages: [{ name: "left-pad", version: "1.0.0", ecosystem: "npm", vulnerabilities: [] }],
          },
        ],
      },
    ],
    blast_radius: [],
  };
}

async function seed(request: APIRequestContext): Promise<string> {
  const agentName = `browser-smoke-${randomBytes(4).toString("hex")}`;
  const response = await request.post("/v1/results/push", {
    data: seedReport(agentName),
    headers: API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {},
  });
  expect(response.status(), await response.text()).toBeLessThan(300);
  return agentName;
}

async function expectAgentListed(page: Page, agentName: string) {
  await page.goto("/agents");
  await expect(page).toHaveURL(/\/agents/);
  await expect(page.getByText(agentName).first()).toBeVisible({ timeout: 60_000 });
}

async function openAccountMenu(page: Page) {
  await page.getByLabel(/^Account menu/).first().click();
  await expect(page.getByLabel("Account details").first()).toBeVisible();
}

test("a browser user signs in, keeps the session across a reload, and signs out", async ({ page, request }) => {
  test.skip(!API_KEY, "No API key: the deployment documents no-auth access; see the next test");
  const agentName = await seed(request);

  await page.goto("/agents");
  await expect(page).toHaveURL(/\/login/);
  const input = page.getByLabel("API key", { exact: true });
  await expect(input).toBeVisible();
  await expect(page.getByText(agentName)).toHaveCount(0);

  await input.fill(API_KEY);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 });

  const cookies = await page.context().cookies();
  const session = cookies.find((cookie) => cookie.name === SESSION_COOKIE);
  expect(session, cookies.map((cookie) => cookie.name).join(",")).toBeTruthy();
  expect(session!.httpOnly).toBe(true);
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored.includes(API_KEY), "the API key must not persist in web storage").toBe(false);

  await expectAgentListed(page, agentName);
  await page.reload();
  await expect(page).toHaveURL(/\/agents/);
  await expect(page.getByText(agentName).first()).toBeVisible({ timeout: 60_000 });
  await expect(page.getByLabel("API key", { exact: true })).toHaveCount(0);
  const me = await page.request.get("/v1/auth/me");
  expect(me.status()).toBe(200);
  expect(await me.json()).toMatchObject({ authenticated: true, auth_required: true });

  await openAccountMenu(page);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
  expect((await page.context().cookies()).find((cookie) => cookie.name === SESSION_COOKIE)?.value ?? "").not.toBe(session!.value);

  await page.goto("/agents");
  await expect(page.getByText(agentName)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Signed out" }).or(page.getByLabel("API key", { exact: true }))).toBeVisible();
  expect((await page.request.get("/v1/agents")).status()).toBe(401);

  // The server revoked the session: replaying the old cookie from a fresh client reads nothing.
  const replay = await playwrightRequest.newContext({
    baseURL: BASE_URL,
    extraHTTPHeaders: { Cookie: `${SESSION_COOKIE}=${session!.value}` },
  });
  try {
    expect((await replay.get("/v1/agents")).status()).toBe(401);
  } finally {
    await replay.dispose();
  }
});

test("the no-auth pilot opens the dashboard with data and offers no sign-out", async ({ page, request }) => {
  test.skip(Boolean(API_KEY), "An API key is configured: the sign-in test covers this deployment");
  const agentName = await seed(request);
  const me = await request.get("/v1/auth/me");
  expect(me.status()).toBe(200);
  expect(await me.json()).toMatchObject({ auth_required: false });

  await expectAgentListed(page, agentName);
  await page.reload();
  await expect(page).toHaveURL(/\/agents/);
  await expect(page.getByText(agentName).first()).toBeVisible({ timeout: 60_000 });

  await openAccountMenu(page);
  await expect(page.getByText("Authentication disabled").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out", exact: true })).toHaveCount(0);

  await page.goto("/login");
  await expect(page).not.toHaveURL(/\/login/, { timeout: 30_000 });
});
