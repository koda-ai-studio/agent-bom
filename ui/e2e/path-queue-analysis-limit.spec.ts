import { expect, type Page } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { withSemanticLayer } from "./helpers/graph-rollup-mocks";

// A populated queue from a capped analysis: the paths shown are real, but they are not all of them.
const estate = "current-estate:0123456789abcdef0123456789abcdef";
const stamp = "2026-10-18T00:00:00Z";
const node = (id: string, entity_type: string, label: string, severity = "none") => withSemanticLayer({
  id, entity_type, label, severity, status: "active", risk_score: 0, attributes: {}, dimensions: {}, data_sources: ["synthetic-fixture"], compliance_tags: [],
});
const nodes = [
  node("agent:planner", "agent", "planner-agent"),
  node("identity:role", "iam_role", "prod-data-role"),
  node("data:warehouse", "data_store", "claims-warehouse", "high"),
];
const path = {
  source: "agent:planner", target: "data:warehouse", hops: nodes.map((n) => n.id), edges: ["assumes", "can_access"],
  composite_risk: 71, summary: "", credential_exposure: [], tool_exposure: [], vuln_ids: [], finding_ids: [],
};

async function routeQueue(page: Page, analysisStatus: Record<string, unknown>) {
  await page.route("**/health", (r) => r.fulfill({ json: { status: "ok", version: "9.8.7" } }));
  await page.route("**/v1/**", (r) => {
    const u = new URL(r.request().url());
    const json = (body: unknown) => r.fulfill({ json: body });
    if (u.pathname === "/v1/auth/me") return json({ authenticated: true, auth_required: false, tenant_id: "fixture", role: "admin", auth_method: "anonymous", memberships: [], configured_modes: [], recommended_ui_mode: "no_auth" });
    if (u.pathname === "/v1/graph/snapshots") return json([{ scan_id: "snapshot-a", created_at: stamp, snapshot_kind: "scan", node_count: 3, edge_count: 2 }]);
    if (u.pathname === "/v1/jobs") return json({ jobs: [] });
    if (u.pathname === "/v1/graph/attack-paths") return json({
      scan_id: estate, tenant_id: "fixture", created_at: stamp, snapshot_generation: "0123456789abcdef0123456789abcdef",
      nodes, edges: [], attack_paths: [path], interaction_risks: [],
      stats: { total_nodes: 3, total_edges: 2, severity_counts: {}, analysis_status: analysisStatus },
      pagination: { total: 1, offset: 0, limit: 10, returned: 1, has_more: false, cursor: "", next_cursor: "" },
      count_metadata: { source: "persisted_graph_paths", snapshot_total: 1, returned: 1, total: 1 },
    });
    return r.fulfill({ status: 404, json: { detail: "Outside fixture" } });
  });
}

const complete = { status: "complete", reason_codes: [], observed: {} };

for (const theme of ["light", "dark"] as const) {
  test(`a capped analysis stays visible over a populated path queue (${theme})`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.addInitScript((t) => localStorage.setItem("agent-bom-theme", t), theme);
    await routeQueue(page, {
      attack_path_fusion: complete,
      agent_identity_reach_paths: { status: "limited", reason_codes: ["target_cap_reached"], observed: { targets: 30 } },
    });
    await page.goto("/security-graph?scan=snapshot-a");

    const notice = page.getByTestId("path-queue-analysis-notice");
    await expect(page.getByRole("region", { name: "Investigation workspace" })).toBeVisible();
    await expect(notice).toBeVisible();
    await expect(notice).toContainText("Attack-path analysis limited");
    await expect(notice).toContainText("agent identity reach: an identity reached more targets than the per-identity cap");

    // Collapsing the queue to read one path must not hide that the list is partial.
    const queue = page.locator("#investigation-queue");
    if (await queue.evaluate((el) => (el as HTMLDetailsElement).open)) await queue.locator("> summary").click();
    await expect(notice).toBeVisible();
  });
}

test("a complete analysis adds no notice to the path queue", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await routeQueue(page, { attack_path_fusion: complete, agent_identity_reach_paths: complete });
  await page.goto("/security-graph?scan=snapshot-a");
  await expect(page.getByRole("region", { name: "Investigation workspace" })).toBeVisible();
  await expect(page.getByTestId("path-queue-analysis-notice")).toHaveCount(0);
});
