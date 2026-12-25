import type { Page } from "@playwright/test";

// Every addressable page emitted by the packaged Next.js build. Dynamic
// templates use a deterministic, non-customer example segment.
export const PRODUCT_ROUTES = [
  "/",
  "/accounts/_",
  "/activity",
  "/advisories",
  "/agents",
  "/agents/architecture",
  "/agents/topology",
  "/audit",
  "/blueprints",
  "/brief",
  "/compliance",
  "/connections",
  "/context",
  "/cost",
  "/cwpp",
  "/demo-estate",
  "/drift",
  "/findings",
  "/fleet",
  "/gateway",
  "/get-started",
  "/governance",
  "/graph",
  "/help",
  "/identity",
  "/insights",
  "/integrations",
  "/inventory",
  "/inventory/agents",
  "/inventory/cloud",
  "/inventory/code",
  "/inventory/containers",
  "/inventory/identities",
  "/inventory/packages",
  "/inventory/servers",
  "/jobs",
  "/live-activity",
  "/login",
  "/manifest",
  "/mesh",
  "/overview",
  "/proxy",
  "/registry",
  "/remediation",
  "/reports",
  "/runtime",
  "/scan",
  "/security-graph",
  "/self-posture",
  "/settings",
  "/skills",
  "/sources",
  "/threat-intel",
  "/traces",
  "/vulns",
] as const;

export function routeBatches() {
  return Array.from({length:8}, (_,i)=>PRODUCT_ROUTES.filter((_,index)=>index%8===i));
}

export async function routeBaseline(page: Page) {
  await page.route("**/v1/**", (route) =>
    route.fulfill({ status: 503, json: { detail: "Unavailable in route smoke" } }),
  );
  await page.route("**/health", (route) =>
    route.fulfill({ json: { status: "ok", version: "0.98.1" } }),
  );
  await page.route("**/version", (route) =>
    route.fulfill({ json: { version: "0.98.1" } }),
  );
  await page.route("**/v1/auth/me", (route) =>
    route.fulfill({
      json: {
        authenticated: true,
        auth_required: false,
        configured_modes: [],
        recommended_ui_mode: "no_auth",
        auth_method: null,
        subject: null,
        role: null,
        role_summary: null,
        tenant_id: "route-smoke",
        memberships: [],
      },
    }),
  );
  await page.route("**/v1/posture/counts", (route) =>
    route.fulfill({
      json: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        total: 0,
        kev: 0,
        compound_issues: 0,
        deployment_mode: "local",
        scan_count: 0,
        scan_sources: [],
        services: {},
      },
    }),
  );
}
