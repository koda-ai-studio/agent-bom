import { expect, type Page } from "@playwright/test";
import { test } from "../e2e/helpers/playwright-test";
import path from "node:path";

import { startStaticDemoServer } from "../scripts/static-demo-server.mjs";

const BASE_PATH = "/agent-bom/demo";
const OUT_DIR = path.resolve(process.cwd(), process.env.STATIC_DEMO_OUT ?? "out");

let server: { origin: string; close: () => Promise<unknown> };
test.beforeAll(async () => { server = await startStaticDemoServer(OUT_DIR, BASE_PATH); });
test.afterAll(async () => { await server.close(); });

const url = (route: string) => `${server.origin}${BASE_PATH}${route}`;
const viewportTransform = (page: Page) => page.locator(".react-flow__viewport").first().evaluate((el) => el.getAttribute("style") ?? "");
/** Nodes (labels included) outside the canvas or under its zoom controls. */
const nodesOutsideCanvas = (page: Page) => page.locator(".react-flow").first().evaluate((flow) => {
  const box = flow.getBoundingClientRect();
  const controls = flow.querySelector(".react-flow__controls")?.getBoundingClientRect();
  const overlaps = (rect: DOMRect, other: DOMRect) => rect.left < other.right && rect.right > other.left && rect.top < other.bottom && rect.bottom > other.top;
  return [...flow.querySelectorAll(".react-flow__node")].filter((node) => {
    const rect = node.getBoundingClientRect();
    return rect.top < box.top || rect.bottom > box.bottom || rect.left < box.left || rect.right > box.right || (controls ? overlaps(rect, controls) : false);
  }).map((node) => node.textContent?.slice(0, 24));
});

async function openInvestigation(page: Page, route = "/security-graph") {
  await page.goto(url(route), { waitUntil: "networkidle" });
  await expect(page.locator(".react-flow__node").first()).toBeVisible();
  await page.waitForTimeout(600);
}

test("a plain wheel over the path canvas scrolls the page; Ctrl + wheel zooms the graph", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openInvestigation(page);
  const canvas = page.locator(".react-flow").first();
  const box = (await canvas.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  const before = await viewportTransform(page);
  await page.mouse.wheel(0, 240);
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
  expect(await viewportTransform(page)).toBe(before);
  await expect(page.getByTestId("wheel-zoom-hint")).toContainText("scroll or pinch to zoom");

  // Clicking the canvas (as when inspecting a node) must not turn the wheel into zoom.
  const clicked = (await canvas.boundingBox())!;
  await page.mouse.click(clicked.x + 12, clicked.y + clicked.height / 2);
  const scrollBefore = await page.evaluate(() => window.scrollY);
  await page.mouse.wheel(0, 240);
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(scrollBefore);
  expect(await viewportTransform(page)).toBe(before);

  // The page scrolled under the pointer; aim at the canvas again.
  const scrolled = (await canvas.boundingBox())!;
  await page.mouse.move(scrolled.x + scrolled.width / 2, scrolled.y + scrolled.height / 2);
  await page.keyboard.down("Control");
  await page.mouse.wheel(0, -240);
  await page.keyboard.up("Control");
  await page.waitForTimeout(300);
  expect(await viewportTransform(page)).not.toBe(before);
});

test("the selected path and its branches fit the canvas, refitted on resize", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openInvestigation(page);
  expect(await nodesOutsideCanvas(page)).toEqual([]);
  // The CVE is the path's last hop, its target, so the package does not repeat that finding as a badge.
  await expect(page.getByTestId("attack-path-node-cve:next")).toHaveAttribute("data-role", "target");
  await expect(page.getByLabel(/^Findings \(\d+\) on next@15\.2\.2/)).toHaveCount(0);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.waitForTimeout(800);
  // Narrower, the whole six-hop path still fits at the readable floor; branches beyond it are panned to and counted.
  const outside = await nodesOutsideCanvas(page);
  for (const hop of ["contractor-reviewer", "jit-prod-reviewer", "prod-ai-admin", "Developer Copilot", "copilot-portal", "next@15.2.2", "CVE-2025-29927"]) {
    expect(outside.some((label) => label?.includes(hop)), hop).toBe(false);
  }
  if (outside.length) await expect(page.getByRole("status").filter({ hasText: "off screen" })).toHaveText(`${outside.length} more ${outside.length === 1 ? "node" : "nodes"} off screen · drag to pan`);
});

test("Impact, Owner and Verify steps show sample evidence for the headline path", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openInvestigation(page, "/security-graph?step=impact");
  const impact = page.getByRole("region", { name: "Path impact" });
  await expect(impact).toContainText(/\d+ assets? exposed to this finding/);
  await expect(impact.getByRole("alert")).toHaveCount(0);

  await openInvestigation(page, "/security-graph?step=owner");
  const owner = page.getByRole("region", { name: "Path owner" });
  await expect(owner).toContainText("data-platform");
  await expect(owner).toContainText("Remediation SLA");
  await expect(owner.getByRole("alert")).toHaveCount(0);

  await page.goto(url("/remediation?view=verification"), { waitUntil: "networkidle" });
  await expect(page.getByText("Awaiting re-verification")).toBeVisible();
  await expect(page.getByText("no sample data in the read-only demo")).toHaveCount(0);
});

test("findings lanes carry counts and the audit log records outcomes", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(url("/findings"), { waitUntil: "networkidle" });
  const vulnerabilities = page.getByRole("tab", { name: /^Vulnerabilities/ });
  await expect(vulnerabilities).toBeVisible();
  await expect(vulnerabilities).not.toContainText("—");
  await expect(vulnerabilities).toContainText(/\d+/);

  await page.goto(url("/audit"), { waitUntil: "networkidle" });
  await expect(page.locator("#main-content")).toContainText(/completed|denied|issued/);
  await expect(page.locator("#main-content")).not.toContainText("Not recorded");
});

for (const theme of ["light", "dark"]) for (const width of [1440, 390]) {
  test(`sample onboarding and source browsing ${theme} ${width}`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    await page.goto(url("/demo-estate"), { waitUntil: "networkidle" });
    await expect(page.getByRole("heading", { name: "Explore the sample estate" })).toBeVisible();
    await page.getByRole("link", { name: "Inspect sample sources" }).click();
    await expect(page.getByRole("table")).toBeVisible();
    await expect(page.getByRole("button", { name: "Register a source" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Add cloud account" })).toHaveCount(0);
    await expect(page.getByTestId("connections-scheduler-disabled-banner")).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: testInfo.outputPath(`sample-sources-${theme}-${width}.png`), fullPage: true });
  });
}

test("unrecorded severity and scan filters resolve from the bundled findings", async ({ page }) => {
  await page.goto(url("/findings?lane=all&scan=scan-proof-ai-platform&severity=high"), { waitUntil: "networkidle" });
  await expect(page.getByText("Findings need the agent-bom API")).toHaveCount(0);
  await expect(page.getByText("Total unavailable", { exact: false })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Vulnerabilities/ })).toContainText(/\d+/);
  await expect(page.getByRole("tab", { name: /^Cloud config/ })).toContainText("0");
});

test("relationship names appear on hover, never as pills on the lines", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openInvestigation(page);
  const canvas = page.getByTestId("attack-path-graph-canvas");
  await expect(canvas.getByRole("tooltip")).toHaveCount(0);
  await expect(page.locator(".graph-relationship-label")).toHaveCount(0);
  const edges = await canvas.locator(".react-flow__edge").count();
  const line = canvas.locator('.react-flow__edge[data-id="user:contractor->sa:jit-review:acted_as"] .react-flow__edge-path');
  const point = await line.evaluate((path: SVGPathElement) => {
    const at = path.getPointAtLength(path.getTotalLength() / 2);
    const screen = new DOMPoint(at.x, at.y).matrixTransform(path.getScreenCTM()!);
    return { x: screen.x, y: screen.y };
  });
  await page.mouse.move(point.x, point.y);
  await expect(canvas.getByRole("tooltip")).toHaveText(/Acted As/);
  await page.mouse.move(0, 0);
  await expect(canvas.getByRole("tooltip")).toHaveCount(0);
  await expect(canvas.locator(".react-flow__edge")).toHaveCount(edges);
});

for (const theme of ["dark", "light"]) {
  test(`findings drill-down and installation links stay usable in the static demo (${theme})`, async ({ page }, testInfo) => {
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    await page.goto(url("/findings?lane=all"), { waitUntil: "networkidle" });
    await expect(page.getByRole("button", { name: "Low 0", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /undefined/ })).toHaveCount(0);
    const assets = page.locator('a[href*="/findings?q="]');
    expect(await assets.count()).toBeGreaterThan(0);
    for (const href of await assets.evaluateAll(links => links.map(link => link.getAttribute("href")))) {
      expect(href).toMatch(/^\/agent-bom\/demo\/findings\?q=/);
    }
    await expect(page.getByTestId("demo-nav-sign-in")).toHaveAttribute("href", "https://koda-ai-studio.github.io/agent-bom/getting-started/quickstart/");
    await expect(page.getByRole("link", { name: /sign in/i })).toHaveCount(0);
    await assets.first().click();
    await expect(page).toHaveURL(/\/agent-bom\/demo\/findings\?q=/);
    await expect(page.getByRole("table", { name: "Findings and supporting evidence" })).toBeVisible();
    await page.screenshot({ path: testInfo.outputPath(`findings-drilldown-${theme}.png`), fullPage: true });
  });
}

for (const theme of ["dark", "light"]) for (const width of [1440, 390]) {
  test(`component findings keep evidence and next steps readable ${theme} ${width}`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    await page.goto(url("/findings?asset=pkg%3Anext&scan=scan-proof-ai-platform"), { waitUntil: "networkidle" });
    const findings = page.getByRole("list", { name: "Component finding records" });
    const context = page.getByRole("complementary", { name: "Component context and next steps" });
    await expect(findings).toContainText("CVE-2025-29927");
    await expect(findings).toContainText("Why this is linked");
    await expect(context.getByRole("link", { name: "Review snapshot remediation" })).toHaveAttribute("href", `${BASE_PATH}/remediation?scan=scan-proof-ai-platform`);
    await expect(context).toContainText("Source collection coverage remains unknown");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const mainBox = (await findings.boundingBox())!, sideBox = (await context.boundingBox())!;
    if (width > 1000) expect(sideBox.x).toBeGreaterThan(mainBox.x + mainBox.width);
    else expect(sideBox.y).toBeGreaterThan(mainBox.y);
    await page.screenshot({ path: testInfo.outputPath(`component-findings-${theme}-${width}.png`), fullPage: true });
  });
}

for (const width of [1440,390]) {
  test(`trace sample access and compare configurations without an API at ${width}`, async ({page},testInfo)=>{
    const unexpected:string[]=[];
    page.on("request", request=>{
      if (!["GET","HEAD"].includes(request.method()) || new URL(request.url()).origin !== server.origin || new URL(request.url()).pathname.includes("/v1/")) unexpected.push(request.method()+" "+request.url());
    });
    await page.setViewportSize({width,height:860});
    await page.goto(url("/security-graph?lens=access"));
    const panel = page.getByRole("region",{name:"Access investigation"});
    await expect(panel.getByRole("heading")).toContainText("Developer Copilot");
    await expect(panel).toContainText("prod-ai-admin");
    await expect(panel).toContainText("jit-prod-reviewer");
    await expect(panel).toContainText("Simulated snapshot");
    await page.screenshot({path:testInfo.outputPath("trace.png")});
    await panel.getByRole("button",{name:"Defend"}).click();
    await expect(panel.getByRole("region",{name:"Grant review"})).toContainText("No policies changed");
    await expect(panel.getByRole("link",{name:/Try your own scan/})).toBeVisible();
    await panel.getByRole("button",{name:"Compare configurations"}).click();
    await expect(panel).toContainText("Branches");
    await expect(panel).toContainText("2 links");
    await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth+1)).toBe(true);
    if (width === 1440) {
      const mark = panel.locator('img[data-protocol-mark="mcp"]:visible').first();
      await expect(mark).toBeVisible();
      await mark.evaluate((img: HTMLImageElement) => img.decode());
      const box = (await mark.boundingBox())!;
      expect(box.width).toBeLessThanOrEqual(28);
      expect(box.height).toBeLessThanOrEqual(28);
    }
    await page.screenshot({path:testInfo.outputPath("branches.png")});
    await panel.getByRole("button",{name:"← Back"}).click();
    await expect(panel.getByRole("heading")).toContainText("Developer Copilot");
    await page.goto(url("/security-graph?lens=access&scan=another-snapshot"));
    await expect(page.getByText("This snapshot is unavailable in the sample.")).toBeVisible();
    expect(unexpected).toEqual([]);
  });
}
