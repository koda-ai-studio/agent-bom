import { expect, type Page } from "@playwright/test";
import { test } from "./helpers/playwright-test";
const stamp = "2026-10-15T00:00:00Z";
const nodes = [
  { id: "package:demo", label: "pillow@9.0.0", entity_type: "package", attributes: { version: "9.0.0" } },
  { id: "vuln:demo", label: "CVE-2023-4863", entity_type: "vulnerability", attributes: { fixed_version: "10.0.1" } },
].map(n => ({ ...n, severity: "high", status: "active", risk_score: 0, dimensions: {}, data_sources: ["fixture"], compliance_tags: [] }));
const edge = { id: "finding", source: nodes[0]!.id, target: nodes[1]!.id, relationship: "vulnerable_to", direction: "directed", weight: 1, traversable: true, evidence: {tier: "static_scan", source: "fixture"}, first_seen: stamp, last_seen: stamp };
const graph = { scan_id: "snapshot", tenant_id: "fixture", created_at: stamp, nodes, edges: [edge], attack_paths: [], interaction_risks: [], stats: { total_nodes: 2, total_edges: 1, node_counts: {}, edge_counts: {}, severity_counts: {}, risk_score: 0 } };
async function fixture(page: Page, topology = graph) {
  const requests: string[] = [];
  await page.route("**/health", r => r.fulfill({ json: {status: "ok"} }));
  await page.route("**/v1/**", r => {
    const u = new URL(r.request().url()); requests.push(u.pathname+u.search);
    if (u.pathname === "/v1/auth/me") return r.fulfill({json: {authenticated: true, auth_required: false, tenant_id: "fixture", role: "admin", auth_method: "anonymous", memberships: [], configured_modes: [], recommended_ui_mode: "no_auth"}});
    if (u.pathname === "/v1/graph/snapshots") return r.fulfill({json: ["snapshot", "previous"].map(scan_id=>({scan_id,created_at:stamp,node_count:topology.nodes.length,edge_count:topology.edges.length}))});
    if (u.pathname === "/v1/graph") return r.fulfill({json: {...topology,pagination:{total:topology.nodes.length,offset:0,limit:100,returned:topology.nodes.length,has_more:false}}});
    if (u.pathname === "/v1/graph/query") return r.fulfill({json: {...topology,roots:[nodes[1]!.id],depth_by_node:{[nodes[0]!.id]:1,[nodes[1]!.id]:0},truncated:false,direction:"reverse",max_depth:1,budget:{}}});
    if (u.pathname.startsWith("/v1/graph/node/")) return r.fulfill({json: {node:nodes[1],sources:[],edges_in:[edge],edges_out:[],neighbors:[nodes[0]!.id],impact:{affected_count:1,max_depth_reached:1,affected_by_type:{package:1}},completeness:{complete:true}}});
    if (u.pathname === "/v1/graph/diff") return r.fulfill({json:{nodes_added:[],nodes_removed:[],nodes_changed:[],edges_added:[],edges_removed:[]}});
    if (u.pathname === "/v1/graph/edges/changes") return r.fulfill({json:{scan_id_old:"previous",scan_id_new:"snapshot",edges_added:[],edges_removed:[],edges_changed:[],edges_unchanged:[],summary:{added:0,removed:0,changed:0,unchanged:0}}});
    if (u.pathname === "/v1/graph/rollup") return r.fulfill({json: {...graph, mode:u.searchParams.has("node")?"drilldown":"rollup",node:u.searchParams.has("node")?{id:u.searchParams.get("node"),label:"Pinned scope"}:null,top_level:[],children:[],summary:{total_nodes:2},completeness:{complete:true},pagination:{offset:0,limit:100,total:0,returned:0,has_more:false}}});
    return r.fulfill({status:404,json:{detail:"Outside fixture"}});
  });
  return requests;
}
for (const theme of ["light", "dark"]) test(`small graph uses its canvas and defers comparison ${theme}`, async({page},info)=>{
  await page.setViewportSize({width:1440,height:1000});
  await page.addInitScript(t=>localStorage.setItem("agent-bom-theme",t),theme);
  const requests=await fixture(page);
  await page.goto("/graph?scan=snapshot&root=vuln%3Ademo&lens=context");
  await expect(page.locator(".react-flow__node")).toHaveCount(2);
  const findingEdge = page.locator('.react-flow__edge').filter({ has: page.locator('[data-label-disclosure="on-demand"]') });
  const findingLabel = page.locator(".graph-relationship-label").filter({ hasText: "Has finding" });
  await expect(findingEdge).toHaveCount(1);
  await expect(findingLabel).toHaveCount(0);
  await expect(findingEdge.locator(".react-flow__edge-path")).toHaveAttribute("marker-end", /.+/);
  // The canvas can still be fitting the graph, so each attempt finds the edge where it is now.
  await expect(async () => {
    const point = await findingEdge.locator(".react-flow__edge-path").evaluate((element) => {
      const path = element as SVGPathElement;
      const at = path.getPointAtLength(path.getTotalLength() / 2);
      const screen = new DOMPoint(at.x, at.y).matrixTransform(path.getScreenCTM()!);
      return { x: screen.x, y: screen.y };
    });
    await page.mouse.move(0, 0);
    await page.mouse.move(point.x, point.y);
    await expect(findingLabel.locator(".relationship-badge svg")).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 10000 });
  await page.mouse.move(0, 0);
  await expect(findingLabel).toHaveCount(0);
  await findingEdge.focus();
  await expect(findingLabel).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(findingLabel).toHaveCount(0);
  await expect(page.getByTestId("graph-entity-drawer").getByRole("heading",{name:"CVE-2023-4863",exact:true})).toBeVisible();
  await expect.poll(async()=>Math.round((await page.locator(".react-flow").boundingBox())!.height)).toBeLessThanOrEqual(560);
  // The compact circle draws 36-46px on screen (it was 66px before the compact canvas).
  await expect.poll(async()=>{
    const canvas=(await page.locator(".react-flow").boundingBox())!;
    const glyphs=await page.locator(".react-flow .graph-entity-glyph").evaluateAll(es=>es.map(e=>e.getBoundingClientRect().toJSON()));
    return glyphs.length===2 && glyphs.every(g=>g.width>=36 && g.x>=canvas.x && g.right<=canvas.x+canvas.width && g.y>=canvas.y && g.bottom<=canvas.y+canvas.height);
  }).toBe(true);
  expect(requests.filter(p=>p.startsWith("/v1/graph/diff?")||p.startsWith("/v1/graph/edges/changes?"))).toEqual([]);
  expect(requests.filter(p=>p.startsWith("/v1/graph/node/"))).toHaveLength(1);
  await page.screenshot({path:info.outputPath(`compact-${theme}.png`),animations:"disabled"});
  const transform = await page.locator(".react-flow__viewport").getAttribute("style");
  await page.locator('.react-flow__node[data-id="package:demo"]').hover();
  await expect(page.locator(".react-flow__viewport")).toHaveAttribute("style", transform!);
  await expect(page.getByTestId("graph-changes-entry")).not.toBeVisible();
  await page.getByTestId("graph-options").locator(":scope > summary").click();
  expect(requests.filter(p=>p.startsWith("/v1/graph/diff?")||p.startsWith("/v1/graph/edges/changes?"))).toEqual([]);
  await expect(page.getByTestId("graph-changes-entry")).toContainText("Compare with previous snapshot");
  await page.getByTestId("graph-changes-entry").getByRole("button", { name: /changed since previous snapshot/i }).click();
  await expect.poll(() => requests.filter(p => p.startsWith("/v1/graph/diff?")).length).toBe(1);
  await expect.poll(() => requests.filter(p => p.startsWith("/v1/graph/edges/changes?")).length).toBe(1);
});
test("an investigation's view, counts and Fit all share one control row with the scope and View & layers", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await fixture(page);
  await page.goto("/graph?scan=snapshot&root=vuln%3Ademo&lens=context");
  await expect(page.locator(".react-flow__node")).toHaveCount(2);
  const toggle = await page.getByRole("button", { name: "View & layers", exact: true }).boundingBox();
  const fit = await page.getByRole("button", { name: "Fit all", exact: true }).boundingBox();
  const options = await page.getByTestId("graph-options").boundingBox();
  const search = await page.getByTitle("Search graph", { exact: true }).boundingBox();
  for (const box of [fit, options, search]) expect(Math.abs(box!.y + box!.height / 2 - (toggle!.y + toggle!.height / 2))).toBeLessThan(12);
  // One control row: the canvas starts right under it.
  const canvas = await page.locator("[data-graph-adaptive-frame]").boundingBox();
  expect(canvas!.y - (toggle!.y + toggle!.height)).toBeLessThan(40);
});

test("graph options open as a popover inside the workspace, clear of the side navigation", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await fixture(page);
  await page.goto("/graph?scan=snapshot&root=vuln%3Ademo&lens=context");
  await expect(page.locator(".react-flow__node")).toHaveCount(2);
  const frame = page.locator("[data-graph-adaptive-frame]");
  await expect(frame).toHaveAttribute("data-graph-camera-settled", "true");
  // The page entrance can still translate the entire frame by a fraction
  // of a pixel. Compare settled geometry, without relaxing the assertion.
  await frame.evaluate(async element => {
    const transitions: Animation[] = [];
    for (let node: Element | null = element; node; node = node.parentElement) {
      transitions.push(...node.getAnimations().filter(a => a.effect?.getTiming().iterations !== Infinity));
    }
    await Promise.allSettled(transitions.map(animation => animation.finished));
  });
  const canvasTop = (await frame.boundingBox())!.y;
  await page.getByTitle("Graph options", { exact: true }).click();
  const panel = page.getByTestId("graph-options").locator("> div");
  await expect(panel).toBeVisible();
  const nav = await page.locator("aside").first().boundingBox();
  expect((await panel.boundingBox())!.x).toBeGreaterThanOrEqual(nav!.x + nav!.width);
  expect((await frame.boundingBox())!.y).toBe(canvasTop);
});

test("a saved scope link opens that scope instead of returning to the estate",async({page})=>{
 const requests=await fixture(page);
 await page.goto("/graph?scan=snapshot&rollup=1&rollup_node=server%3Apinned");
 await expect.poll(()=>requests.filter(p=>p.startsWith("/v1/graph/rollup?")&&p.includes("node=server%3Apinned")).length).toBeGreaterThan(0);
 await expect(page).toHaveURL(/rollup_node=server%3Apinned/);
});

for (const theme of ["light", "dark"]) test(`three evidence sources stay readable ${theme}`, async ({ page }, info) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.addInitScript(t => localStorage.setItem("agent-bom-theme", t), theme);
  const sources = ["pinned-package.txt", "image inventory", "deployment occurrence"].map((label, index) => ({
    ...nodes[0]!, id: `source:${index}`, label, entity_type: index === 0 ? "source_file" : "container", severity: "none",
  }));
  const topology = { ...graph, stats: { ...graph.stats, total_nodes: 5, total_edges: 4 }, nodes: [...sources, ...nodes], edges: [edge, ...sources.map(source => ({
    ...edge, id: source.id, source: source.id, target: nodes[0]!.id, relationship: "contains",
  }))] };
  await fixture(page, topology);
  await page.goto("/graph?scan=snapshot&rollup=0&layers=sourceFile,container,package,vulnerability");
  await expect(page.locator(".react-flow__node")).toHaveCount(5);
  await page.locator('.react-flow__node[data-id="vuln:demo"]').click();
  await expect(page.getByTestId("graph-entity-drawer")).toBeVisible();
  await expect.poll(async () => page.locator(".react-flow .graph-entity-glyph").evaluateAll(es => Math.min(...es.map(e => e.getBoundingClientRect().width))))
    .toBeGreaterThanOrEqual(36); // The compact circle draws 36-46px; it was 62px before the compact canvas.
  const before = (await page.locator(".react-flow").boundingBox())!;
  await page.screenshot({ path: info.outputPath(`evidence-${theme}.png`), animations: "disabled" });
  await page.setViewportSize({ width: 1680, height: 900 });
  await expect.poll(async () => (await page.locator(".react-flow").boundingBox())!.width).toBeGreaterThan(before.width);
  await expect.poll(async () => {
    const canvas = (await page.locator(".react-flow").boundingBox())!;
    return canvas.y + canvas.height <= 900;
  }).toBe(true);
  await page.screenshot({ path: info.outputPath(`evidence-resized-${theme}.png`), animations: "disabled" });
  // View & layers opens as a sheet over the page: the canvas keeps its size and place, and Escape closes it.
  const closed = (await page.locator(".react-flow").boundingBox())!;
  await page.getByRole("button", { name: "View & layers" }).click();
  await expect(page.getByTestId("graph-view-sheet")).toBeVisible();
  const during = (await page.locator(".react-flow").boundingBox())!;
  expect(Math.abs(during.y - closed.y)).toBeLessThanOrEqual(1);
  expect(Math.abs(during.height - closed.height)).toBeLessThanOrEqual(1);
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("graph-view-sheet")).toHaveCount(0);
});

for (const theme of ["light", "dark"]) for (const width of [390, 1440]) {
  test(`layer selection and traversal retain the snapshot at ${width}px in ${theme}`, async ({page}, info) => {
    await page.setViewportSize({width, height: 940});
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    await fixture(page, graph);
    await page.goto("/graph?scan=snapshot&rollup=0&layers=package,vulnerability");
    await expect(page.locator(".react-flow__node")).toHaveCount(2);
    const toggle = page.getByRole("button", {name: "View & layers", exact: true});
    await toggle.click();
    const panel = page.getByTestId("graph-view-sheet");
    const layers = panel.getByRole("button", {name: /^Layers/});
    await expect(layers).toHaveText(/2\/2 on/);
    const packages = panel.getByRole("checkbox", {name: "Packages"});
    await packages.click();
    await expect(layers).toHaveText(/1\/2 on/);
    await expect(page.getByRole("heading", {name: "CVE-2023-4863"})).toBeVisible();
    await expect(page.locator('a[href="/findings?scan=snapshot&cve=CVE-2023-4863"]')).toBeVisible();
    await page.screenshot({path: info.outputPath(`layers-${theme}-${width}.png`), animations: "disabled"});
    await packages.click();
    await expect(page.locator(".react-flow__node")).toHaveCount(2);
    await panel.getByRole("button", {name: /^Traversal/}).click();
    await panel.getByRole("combobox", {name: "Graph traversal depth"}).selectOption("2");
    await page.keyboard.press("Escape");
    await expect(toggle).toBeFocused();
    await expect(page).toHaveURL(/scan=snapshot/);
  });
}
