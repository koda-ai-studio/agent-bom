// UI half of scripts/run_connected_scale_qualification.py. Run from ui/ so
// Playwright resolves from ui/node_modules. Serves the NEXT_EXPORT build from
// disk and forwards /v1/** and /health to the qualification API with its
// trusted-proxy headers, so no CORS or extra server is involved.
import { createRequire } from "node:module";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";

const require = createRequire(path.join(process.cwd(), "package.json"));
const { chromium } = require("@playwright/test");

const api = process.env.QUAL_API;
const dist = process.env.QUAL_UI_DIST;
const apiHeaders = JSON.parse(process.env.QUAL_HEADERS);
const marks = JSON.parse(process.env.QUAL_MARKS);
const outDir = process.env.QUAL_OUT;
const origin = "http://agent-bom.qualification";
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml",
  ".txt": "text/plain", ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon" };

async function staticFile(pathname) {
  const clean = decodeURIComponent(pathname).replace(/\/+$/, "") || "/index";
  for (const candidate of [clean, `${clean}.html`, `${clean}/index.html`]) {
    const file = path.join(dist, candidate);
    if (!file.startsWith(dist)) break;
    try {
      if ((await stat(file)).isFile()) return file;
    } catch { /* try the next candidate */ }
  }
  return path.join(dist, "404.html");
}

function tracker(page) {
  const inflight = new Set();
  const calls = [];
  let lastChange = Date.now();
  page.on("request", req => { if (new URL(req.url()).pathname.startsWith("/v1/")) { inflight.add(req); lastChange = Date.now(); } });
  const done = req => {
    if (!inflight.delete(req)) return;
    lastChange = Date.now();
    const timing = req.timing();
    calls.push({ path: new URL(req.url()).pathname + new URL(req.url()).search, ms: Math.round(timing.responseEnd), failed: !!req.failure() });
  };
  page.on("requestfinished", done);
  page.on("requestfailed", done);
  return {
    calls,
    async settled(quietMs = 1000, timeoutMs = 300_000) {
      const began = Date.now();
      while (Date.now() - began < timeoutMs) {
        if (inflight.size === 0 && Date.now() - lastChange >= quietMs) return Date.now() - quietMs;
        await new Promise(r => setTimeout(r, 50));
      }
      throw new Error(`API traffic did not settle: ${[...inflight].map(r => r.url()).join(", ")}`);
    },
  };
}

async function heapMiB(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Performance.enable");
  const { metrics } = await cdp.send("Performance.getMetrics");
  const used = metrics.find(m => m.name === "JSHeapUsedSize")?.value ?? 0;
  return Math.round(used / 2 ** 20);
}

async function paints(page) {
  return page.evaluate(() => Object.fromEntries(performance.getEntriesByType("paint").map(e => [e.name, Math.round(e.startTime)])));
}

function summarize(calls) {
  const ok = calls.filter(c => !c.failed);
  const slowest = [...ok].sort((a, b) => b.ms - a.ms).slice(0, 3);
  return { api_calls: calls.length, failed_calls: calls.length - ok.length, slowest_calls: slowest };
}

async function openPage(browser, route) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.route("**/*", async r => {
    const url = new URL(r.request().url());
    if (url.pathname.startsWith("/v1/") || url.pathname === "/health") {
      try {
        const response = await r.fetch({ url: `${api}${url.pathname}${url.search}`, headers: { ...r.request().headers(), ...apiHeaders }, timeout: 300_000 });
        return await r.fulfill({ response });
      } catch (error) {
        // A closed page aborts its in-flight calls; never let that crash the probe.
        return r.abort().catch(() => undefined);
      }
    }
    const file = await staticFile(url.pathname);
    return r.fulfill({ status: file.endsWith("404.html") ? 404 : 200, body: await readFile(file),
      contentType: TYPES[path.extname(file)] ?? "application/octet-stream" });
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(String(e).slice(0, 300)));
  const track = tracker(page);
  const began = Date.now();
  await page.goto(`${origin}${route}`, { waitUntil: "domcontentloaded" });
  const settledAt = await track.settled();
  return { context, page, track, errors, began, settledMs: settledAt - began };
}

const results = { failures: [] };
const browser = await chromium.launch();
try {
  // Investigation: the attack-path workspace over the whole estate.
  {
    const { context, page, track, errors, settledMs } = await openPage(browser, "/security-graph");
    const text = await page.locator("main").innerText().catch(() => "");
    const pathRows = (text.match(/CVE-2026-\d{6}/g) ?? []).length;
    results.investigation = { route: "/security-graph", paint: await paints(page), settled_ms: settledMs, heap_mib: await heapMiB(page),
      cves_rendered: pathRows, page_errors: errors, ...summarize(track.calls) };
    await page.screenshot({ path: path.join(outDir, "investigation.png") });
    if (!pathRows) results.failures.push("investigation_rendered_no_paths");
    await context.close();
  }
  // Roll-up: first frame, then drill org -> account through the scope picker and "Open scope".
  {
    const { context, page, track, errors, settledMs } = await openPage(browser, "/graph?rollup=1");
    const scopeText = await page.locator("main").innerText().catch(() => "");
    const topLevel = Number((scopeText.match(/of ([\d,]+) top-level scopes/) ?? [])[1]?.replaceAll(",", "") ?? NaN);
    const first = { route: "/graph?rollup=1", paint: await paints(page), settled_ms: settledMs, heap_mib: await heapMiB(page),
      top_level_scopes_reported: topLevel, page_errors: [...errors], ...summarize(track.calls) };
    await page.screenshot({ path: path.join(outDir, "rollup.png") });
    const steps = [];
    async function step(name, act, expectText) {
      const before = track.calls.length;
      const began = Date.now();
      try {
        await act();
      } catch (error) {
        steps.push({ step: name, error: String(error).slice(0, 200) });
        return;
      }
      const settledAt = await track.settled(750);
      steps.push({ step: name, interaction_ms: Math.max(0, settledAt - began), requests: track.calls.slice(before).map(c => `${c.ms}ms ${c.path}`).slice(0, 6),
        expected_text: String(expectText), expected_visible: (await page.getByText(expectText).count()) > 0, heap_mib: await heapMiB(page) });
      await page.screenshot({ path: path.join(outDir, `rollup-${name}.png`) });
    }
    const openFirst = () => page.getByRole("button", { name: "Open scope" }).or(page.getByRole("link", { name: "Open scope" })).first().click({ timeout: 10_000 });
    await step("open_org_scope", openFirst, /account-\d{5}/);
    // The scope list is ordered by contained risk; drill into whichever account leads it.
    const lead = (await page.getByText(/^Start with account-\d{5}$/).first().innerText({ timeout: 10_000 }).catch(() => "")).replace("Start with ", "");
    await step("open_account_scope", openFirst, lead ? lead.replace("account-", "prod-") : /prod-\d{5}/);
    await step("open_environment_scope", openFirst, /eks-\d{5}-\d/);
    results.rollup = { ...first, drill: steps };
    if (!(topLevel > 0)) results.failures.push("rollup_reported_no_scopes");
    for (const s of steps) if (s.error || !s.expected_visible) results.failures.push(`rollup_${s.step}`);
    await context.close();
  }
} finally {
  await browser.close();
}
console.log(JSON.stringify(results));
