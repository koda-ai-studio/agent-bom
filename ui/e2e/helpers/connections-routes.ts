import type { Page } from "@playwright/test";

// Mocks the connections API so Connections pages render without a live backend.

const CONNECTION = {
  id: "conn-1",
  tenant_id: "default",
  provider: "aws",
  display_name: "Production account",
  role_ref: "arn:aws:iam::123456789012:role/agent-bom-readonly",
  has_external_id: true,
  regions: ["us-east-1", "us-west-2"],
  status: "active",
  status_detail: "",
  created_at: "2026-06-27T00:00:00Z",
  updated_at: "2026-06-27T01:00:00Z",
  last_scan_at: "2026-06-27T01:00:00Z",
  scan_interval_minutes: 60,
};

const PENDING = {
  ...CONNECTION,
  id: "conn-2",
  display_name: "Staging account",
  status: "pending",
  last_scan_at: null,
  regions: ["eu-west-1"],
  scan_interval_minutes: null,
};

export async function routeConnections(page: Page) {
  await page.route("**/health", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify({ status: "ok", version: "0.98.1" }) }),
  );
  await page.route("**/version", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify({ version: "0.98.1" }) }),
  );
  await page.route("**/v1/auth/me", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        authenticated: true,
        auth_required: false,
        configured_modes: [],
        recommended_ui_mode: "no_auth",
        auth_method: "anonymous",
        subject: null,
        role: "analyst",
        role_summary: {
          role: "analyst",
          ui_role: "contributor",
          display_name: "Contributor",
          description: "Synthetic browser-test role",
          capabilities: ["inventory.read", "scan.run", "sources.manage"],
          capability_matrix: [],
          can_see: [],
          can_do: [],
          cannot_do: [],
        },
        tenant_id: "default",
        memberships: [],
        request_id: "req-conn-e2e",
        trace_id: "trace-conn-e2e",
        span_id: "span-conn-e2e",
      }),
    }),
  );
  await page.route("**/v1/posture/counts", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ critical: 0, high: 0, medium: 0, low: 0, total: 0, kev: 0, compound_issues: 0 }),
    }),
  );
  await page.route("**/v1/cloud/connections", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        schema_version: "cloud.connections.v1",
        tenant_id: "default",
        connections: [CONNECTION, PENDING],
        count: 2,
      }),
    }),
  );
  await page.route("**/v1/sources", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        schema_version: "sources.v1",
        tenant_id: "default",
        sources: [],
        count: 0,
      }),
    }),
  );
  // The Sources segment also loads connector / schedule / provider state.
  await page.route("**/v1/connectors", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify({ connectors: [] }) }),
  );
  await page.route("**/v1/schedules", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify([]) }),
  );
  await page.route("**/v1/discovery/providers", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        contract_version: "1",
        entrypoints_enabled: false,
        provider_count: 0,
        warnings: [],
        providers: [],
      }),
    }),
  );
}
