import { expect, type Page } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { createRequire } from "node:module";
import { withSemanticLayer } from "./helpers/graph-rollup-mocks";
const resolveModule = createRequire(`${__dirname}/../package.json`);
test.use({ bypassCSP: true });

// Contracts formerly exercised through separate Context/Mesh canvases now use
// the same bounded query, selection, and relationship inspector as other links.
const root = "agent:root";
const stamp = "2026-10-12T00:00:00Z";
const observed = "2026-09-01T00:00:00Z";
const node = (id: string, entity_type = "server", attributes = {}) => withSemanticLayer({ id, label: id.split(":").at(-1), entity_type, attributes, severity: "none", risk_score: 0, status: "active", data_sources: ["fixture"], dimensions: {}, compliance_tags: [] });
const role = node("role:conditional", "role", { admin_equivalence_status: "conditional_admin", admin_equivalence_resource_scopes: ["arn:aws:iam::123456789012:*"] });
const nodes = [node(root, "agent"), role, ...Array.from({ length: 30 }, (_, i) => node(`server:${i}`))];
const edges = nodes.slice(1).map(n => ({ id: `edge:${n.id}`, source: root, target: n.id, relationship: n.id === role.id ? "assumes" : "uses", direction: "bidirectional", weight: 1, traversable: false, first_seen: stamp, last_seen: stamp, evidence: { basis: "configured", observed_at: observed, packages: ["fixture-package@1.0"] } }));
async function fixture(page: Page) {
  const queries: Array<{roots: string[]; max_nodes: number; direction: string; scan_id: string}> = [];
  await page.route("**/health", route => route.fulfill({json: {status: "ok", demo_mode: false}}));
  await page.route("**/v1/**", route => {
    const url = new URL(route.request().url());
    if (url.pathname === "/v1/auth/me") return route.fulfill({json: {authenticated: true, auth_required: false, tenant_id: "fixture", role: "admin", auth_method: "anonymous", memberships: [], configured_modes: [], recommended_ui_mode: "no_auth"}});
    if (url.pathname === "/v1/graph/snapshots") return route.fulfill({json: [{scan_id: "snapshot", created_at: stamp, node_count: nodes.length, edge_count: edges.length}]});
    if (url.pathname === "/v1/graph/query") {
      const body = route.request().postDataJSON(); queries.push(body);
      const selected = body.roots[0] === root ? nodes.slice(0, body.max_nodes) : [nodes.find(n => n.id === body.roots[0])!, nodes[0]!];
      const ids = new Set(selected.map(n => n.id));
      const relations = edges.filter(e => ids.has(e.source) && ids.has(e.target));
      return route.fulfill({json: {scan_id: body.scan_id, tenant_id: "fixture", created_at: stamp, roots: body.roots, nodes: selected, edges: relations, attack_paths: [], interaction_risks: [], depth_by_node: Object.fromEntries(selected.map(n => [n.id, n.id === body.roots[0] ? 0 : 1])), truncated: body.roots[0] === root, direction: body.direction, max_depth: body.max_depth, stats: {total_nodes: selected.length, total_edges: relations.length, node_counts: {}, edge_counts: {}, severity_counts: {}, risk_score: 0}, budget: {}}});
    }
    return route.fulfill({status: 404, json: {detail: "Outside recorded fixture"}});
  });
  return queries;
}

/** Bounded investigations group five or more siblings; expand every group to inspect each card. */
async function expandGroups(page: Page) {
  const pill = page.getByRole("button", { name: /^Expand \d+ (members|findings)$/ });
  // A group can sit outside a phone's clipped canvas; activate it directly.
  while (await pill.count()) await pill.first().dispatchEvent("click");
}
for (const theme of ["light", "dark"] as const) for (const width of [1440, 390]) {
  test(`shared workspace bounds expansion and preserves conditional evidence ${theme} ${width}`, async ({page}, testInfo) => {
    await page.setViewportSize({width, height: 1000});
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    const queries = await fixture(page);
    await page.goto(`/graph?lens=context&scan=snapshot&root=${root}`);
    const inspector = page.getByTestId("graph-entity-drawer");
    await expect(inspector.getByRole("heading", {name: "root", exact: true})).toBeVisible();
    expect(queries[0]?.max_nodes).toBe(4);
    await expect(page.locator(".react-flow__node")).toHaveCount(4);
    // A root investigation adds a reachability overlay; it must retain the
    // recorded verbs and uncertainty just like the ordinary graph.
    if (width === 390) {
      // A phone reads the investigation as a list; each relationship group keeps its evidence qualifier.
      await expect(page.getByTestId("graph-connections-list").getByRole("heading").filter({hasText: /configured/})).toHaveCount(2);
      if (await inspector.isVisible()) await inspector.getByRole("button", {name: "Close", exact: true}).click();
      await page.getByRole("group", {name: "Investigation view"}).getByRole("button", {name: "Graph", exact: true}).click();
    } else {
      // The compact canvas names a relationship only when it is inspected.
      await expect(page.locator(".graph-relationship-label")).toHaveCount(0);
      await page.locator('.react-flow__edge:not([data-id^="display:"])').first().focus();
      await expect(page.locator(".graph-relationship-label")).toHaveCount(1);
      await page.locator('.react-flow__edge:not([data-id^="display:"])').first().blur();
    }
    if (width === 390 && await inspector.isVisible()) await inspector.getByRole("button", {name: "Close", exact: true}).click();
    await page.getByRole("button", {name: "Show more connections", exact: true}).click();
    await expect.poll(async () => { await expandGroups(page); return page.locator(".react-flow__node").count(); }).toBe(8);
    expect(queries.at(-1)?.max_nodes).toBe(8);
    if (width === 390 && await inspector.isVisible()) await inspector.getByRole("button", {name: "Close", exact: true}).click();
    expect(queries.every(q => q.scan_id === "snapshot" && q.roots[0] === root)).toBe(true);
    // The docked inspector keeps the selected root readable after expansion.
    // Explicitly frame the overview before selecting a different branch.
    if (width === 1440) await page.getByRole("button", {name: "Fit all", exact: true}).click();
    // Selecting a recorded node does not implicitly fetch or expand its graph.
    const count = queries.length;
    // An expanded neighborhood can exceed the readable camera. Inspect the
    // identity group instead of trying to click an offscreen role.
    const context = page.getByLabel("Investigation context", { exact: true });
    if (width === 390) await context.getByLabel("Graph context", { exact: true }).selectOption("identity");
    else await context.getByRole("button", { name: "Identity and access context", exact: true }).click();
    await expect(page.locator(".react-flow__node")).toHaveCount(2);
    const conditional = page.locator('.react-flow__node[data-id="role:conditional"]');
    // A phone frames the root card alone and the canvas undoes any scroll that
    // would reveal the role, so a pointer cannot reach it; activate it directly.
    if (width === 390) await conditional.dispatchEvent("click");
    else {
      await expect(page.locator("[data-graph-adaptive-frame]")).toHaveAttribute("data-graph-camera-settled", "true");
      await conditional.click();
    }
    await expect(inspector.getByText("Conditional admin", {exact: true})).toBeVisible();
    await expect(inspector.getByText(/request context has not been verified/)).toBeVisible();
    await expect(inspector.getByText(/Scope: arn:aws:iam/)).toBeVisible();
    expect(queries).toHaveLength(count);
    if (width === 390) await inspector.getByRole("button", {name: "Close", exact: true}).click();
    const edge = page.locator('.react-flow__edge[data-id="edge:role:conditional"]');
    await edge.focus(); await edge.press("Space");
    const receipt = page.getByLabel("Relationship details", {exact: true});
    await expect(receipt.getByText("root ↔ conditional", {exact: true})).toBeVisible();
    await expect(receipt.getByText(/does not establish execution/)).toBeVisible();
    await expect(receipt.getByLabel("Relationship summary")).toContainText("root is configured to assume conditional.");
    await page.screenshot({path: testInfo.outputPath(`qualified-relationship-${theme}-${width}.png`), animations: "disabled"});
    await receipt.getByText("Technical details", {exact: true}).click();
    await receipt.getByText("Recorded evidence", {exact: true}).click();
    await expect(receipt.getByText(/fixture-package@1.0/)).toBeVisible();
    await page.keyboard.press("Escape"); await expect(edge).toBeFocused();
    if (width === 390) await context.getByLabel("Graph context", { exact: true }).selectOption("all");
    else await context.getByRole("button", { name: "All relationships", exact: true }).click();
    await expect(page.locator(".react-flow__node")).toHaveCount(8);
    const usageEdge = page.locator('.react-flow__edge[data-id="edge:server:0"]');
    await usageEdge.focus(); await usageEdge.press("Space");
    await expect(receipt.getByLabel("Relationship summary")).toContainText("Whether a tool was actually called.");
    await receipt.getByText("Technical details", {exact: true}).click();
    await expect(receipt.getByRole("region", { name: "Why linked" })).toContainText("It does not establish that a tool was called.");
    await expect(receipt.getByLabel("Recorded link evidence")).toContainText("configured");
    const freshness = receipt.getByLabel("Relationship evidence and freshness");
    await expect(freshness).toContainText("Static / configured");
    await expect(freshness).toContainText(observed);
    await expect(freshness).toContainText(stamp);
    await expect(receipt.getByText(/Traversal eligibility does not establish runtime reachability/)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
    await page.screenshot({path: testInfo.outputPath(`relationship-explanation-${theme}-${width}.png`), animations: "disabled"});
    await page.keyboard.press("Escape"); await expect(usageEdge).toBeFocused();
    // A new canonical root replaces the bounded window, without old branches.
    await page.evaluate(() => history.pushState(null, "", "/graph?lens=mesh&scan=snapshot&root=role%3Aconditional"));
    await expect(inspector.getByRole("heading", {name: "conditional", exact: true})).toBeVisible();
    await expect(page.locator(".react-flow__node")).toHaveCount(2);
    expect(queries.at(-1)?.roots).toEqual([role.id]);
    await expect(page.getByRole("link", {name: "Inspect in lineage"})).toHaveCount(0);
    if (width === 390) {
      const dialog = page.getByRole("dialog", { name: "conditional", exact: true });
      await expect(dialog).toHaveCSS("opacity", "1");
      await page.screenshot({path: testInfo.outputPath(`shared-detail-${theme}-${width}.png`), animations: "disabled"});
      await inspector.getByRole("button", {name: "Close", exact: true}).click();
    }
    await expect.poll(async () => {
      const selected = await page.locator('[data-id="role:conditional"].react-flow__node').boundingBox();
      const canvas = await page.locator(".react-flow").boundingBox();
      return Boolean(selected && canvas && selected.width >= 140 && selected.x >= canvas.x &&
        selected.x + selected.width <= canvas.x + canvas.width && selected.y >= canvas.y &&
        selected.y + selected.height <= canvas.y + canvas.height);
    }).toBe(true);
    if (width === 390) {
      // Closing the inspector should leave both ends of this short path readable.
      await expect.poll(() => page.locator(".react-flow").evaluate(canvas => {
        const frame = canvas.getBoundingClientRect();
        return Array.from(canvas.querySelectorAll(".react-flow__node")).filter(node => {
          const box = node.getBoundingClientRect();
          return box.top >= frame.top && box.bottom <= frame.bottom;
        }).length;
      })).toBe(2);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
    await page.evaluate(() => window.scrollTo(0, 0));
    const heading = await page.getByRole("heading", { name: "Investigation", exact: true }).boundingBox();
    const header = await page.getByRole("banner").boundingBox();
    expect(heading!.y).toBeGreaterThanOrEqual(header!.y + header!.height);
    await page.screenshot({path: testInfo.outputPath(`shared-evidence-${theme}-${width}.png`), fullPage: true, animations: "disabled"});
    await page.addScriptTag({ path: resolveModule.resolve("axe-core/axe.min.js") });
    const violations = await page.evaluate(async () => {
      const axe = (window as unknown as { axe: typeof import("axe-core") }).axe;
      const result = await axe.run(document);
      return result.violations.filter(item => item.impact === "serious" || item.impact === "critical");
    });
    await testInfo.attach("graph-accessibility", { body: JSON.stringify(violations), contentType: "application/json" });
    expect(violations).toEqual([]);
  });
}

test("identity context survives bounded expansion and grouped drilldown", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  const queries = await fixture(page);
  await page.goto(`/graph?lens=context&scan=snapshot&root=${root}`);
  for (const count of [4, 8, 16]) {
    // Each page renders asynchronously; expand whatever group it brings before counting.
    await expect.poll(async () => { await expandGroups(page); return page.locator(".react-flow__node").count(); }).toBe(count);
    await page.getByRole("button", { name: "Show more connections", exact: true }).click();
  }
  await expect(page.locator(".react-flow__node")).toHaveCount(6);
  await page.getByRole("button", { name: "Expand 19 members", exact: true }).click();
  await expect(page.locator(".react-flow__node")).toHaveCount(24);
  const context = page.getByLabel("Investigation context", { exact: true });
  await expect(context).toContainText("24 of 24 nodes in this view");
  await context.getByRole("button", { name: "Identity and access context", exact: true }).click();
  await expect(page.locator(".react-flow__node")).toHaveCount(2);
  expect(queries.map(query => query.max_nodes)).toEqual([4, 8, 16, 24]);
});
