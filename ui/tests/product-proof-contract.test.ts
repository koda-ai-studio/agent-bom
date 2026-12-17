import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const source = fs.readFileSync(path.join(process.cwd(), "scripts", "capture-product-proof.mjs"), "utf8");
const provenanceSource = fs.readFileSync(path.join(process.cwd(), "scripts", "product-proof-provenance.mjs"), "utf8");
const findingsQueue = ["findings-queue.tsx", "findings/finding-identity.tsx", "findings/finding-queue-cells.tsx"]
  .map(file => fs.readFileSync(path.join(process.cwd(), "components", file), "utf8")).join("\n");
const graphPage = ["app/graph/graph-page-client.tsx", "hooks/use-graph-page-data.tsx", "hooks/use-graph-canvas-model.tsx", "hooks/use-graph-page-actions.tsx", "components/graph-page-view.tsx", "lib/graph-display-elements.ts"]
  .map(file => fs.readFileSync(path.join(process.cwd(), file), "utf8")).join("\n");
const exposurePath = fs.readFileSync(path.join(process.cwd(), "components", "exposure-path-command-center.tsx"), "utf8");

describe("product proof capture contract", () => {
  it("waits for the eight-node inventory query before checking the context map", () => {
    const block = source.slice(source.indexOf("const prepareContextNeighborhood"), source.indexOf("const prepareHorizontalNeighborhood"));
    expect(block).toContain("contextPage.waitForResponse(");
    expect(block).toContain("request.max_nodes === CONTEXT_MAP_NODES.length");
    expect(block).not.toContain("repoWrite.isVisible()");
    expect(block).toContain("toHaveCount(CONTEXT_MAP_NODES.length)");
  });

  it("keeps generated capability assessment separate from the demo's overall risk", async () => {
    const { buildGraph } = await import("../scripts/product-proof-graph.mjs");
    const tool = buildGraph().nodes.find(node => node.id === "tool:exec")!;
    expect(tool).toMatchObject({attributes: {capability_risk: {score: 5, basis: "mcp_capability_risk_declared"}}});
    expect(tool).not.toHaveProperty("risk_assessment");
  });
  it("expects recorded evidence for the explicitly simulated configuration mesh", async () => {
    const { buildGraph } = await import("../scripts/product-proof-graph.mjs");
    const links = buildGraph().edges.filter(edge => ["uses", "hosted_on"].includes(edge.relationship)
      && ["container:copilot-portal", "server:github", "server:filesystem"].includes(edge.target));
    expect(links).toHaveLength(4);
    for (const link of links) expect(link.evidence).toMatchObject({ tier: "static_scan", simulated: true, source: "synthetic-config-scan" });
    const start = source.indexOf('"mesh-live.png", async');
    const capture = source.slice(start, source.indexOf("await capture(", start + 1));
    expect(capture).toContain('/Recorded relationship/i');
  });
  it("pins the optional advice status instead of querying an absent API", () => {
    expect(source).toContain('await page.route("**/v1/ai/status"');
    expect(source).toContain('schema_version: "ai.status.v1"');
  });

  it("opens the selected path before capturing its mobile canvas", () => {
    const start = source.indexOf('"security-graph-mobile-live.png", async');
    const block = source.slice(start, source.indexOf("await capture(", start + 1));
    const select = block.indexOf('getByRole("button", { name: "Selected path", exact: true }).click()');
    expect(select).toBeGreaterThan(0);
    expect(select).toBeLessThan(block.indexOf('getByTestId("security-graph-investigation")'));
  });

  it("carries advisory severity on every overview queue fixture path", async () => {
    const { buildGraph } = await import("../scripts/product-proof-graph.mjs");
    const advisories = JSON.parse(fs.readFileSync(path.join(process.cwd(), "fixtures/gallery-advisories.json"), "utf8")).advisories;
    const advisory = (id: string) => advisories.find((item: { id: string }) => item.id === id);
    const paths = buildGraph().attack_paths;
    expect(paths).toHaveLength(4);
    expect(paths.some(path => path.source === "container:copilot-portal" && path.target === "cve:next")).toBe(true);
    for (const item of paths.filter((entry) => entry.vuln_ids.length)) expect(item.severity).toBe(advisory(item.vuln_ids[0]).severity);
  });

  it("verifies its own spawned listener before opening a capture browser", () => {
    expect(source).toContain("await waitForOwnedServer(BASE_URL, server)");
    expect(source.indexOf("await waitForOwnedServer(BASE_URL, server)")).toBeLessThan(source.indexOf("browser = await chromium.launch()"));
  });

  it("scopes capture inputs to paths that can affect a rendered pixel, not the whole ui/ tree", () => {
    // Regression guard for a devDependency-only bump (e.g. @types/node) no
    // longer re-tripping release CI: PRODUCT_SCREENSHOT_INPUTS must be a
    // narrow, explicit allowlist, never the bare "ui" directory.
    expect(provenanceSource).not.toMatch(/PRODUCT_SCREENSHOT_INPUTS\s*=\s*\[\s*"ui"\s*,/);
    for (const included of ["ui/app", "ui/components", "ui/hooks", "ui/lib", "ui/public", "ui/server", "ui/fixtures"]) {
      expect(provenanceSource).toContain(`"${included}"`);
    }
    expect(provenanceSource).toContain("dependencyDigestEntries");
    expect(provenanceSource).toContain('delete data.packages["node_modules/@types/node"]');
    expect(provenanceSource).toContain('"package-lock.json"');
    expect(provenanceSource).toContain("#render-inputs");
  });

  it("uses published advisories in simulated gallery workloads and a hash-pinned correlation lab", () => {
    expect(source).toContain("REFERENCE_LAB_PROOF_PATH");
    expect(source).toContain("REFERENCE_LAB_DIGEST_PATH");
    expect(source).toContain("Reference evidence lab proof is stale");
    expect(source).toContain("Reference evidence lab source receipt is stale");
    expect(source).toContain("Reference evidence lab explicit policy smoke is not verified");
    expect(source).toContain("REFERENCE_LAB.source_artifacts");
    expect(source).toContain("CVE-2023-4863");
    expect(source).not.toContain("DEMO-VULN-");
    expect(source).toContain('from "./product-proof-graph.mjs"');
    expect(fs.readFileSync(path.join(process.cwd(), "scripts", "product-proof-graph.mjs"), "utf8")).toContain("gallery-advisories.json");
    expect(source).toContain("checkAdvisoryFixtures();");
    expect(source).not.toContain('source: "nvd"');
    expect(source).not.toContain("is_kev: true");
    expect(source).not.toMatch(/\b(?:epss_score|is_kev|cisa_kev|kev)\s*:/);
    expect(source).not.toMatch(/function vuln\([^)]*epss/);
    expect(source).not.toMatch(/cve:\s*\["DEMO-VULN-[^"]+",\s*"[^"]+",\s*\d+(?:\.\d+)?,\s*0\.\d+/);
  });

  it("fails capture on HTTP, browser, visible, or version errors", () => {
    expect(source).toContain("response.ok()");
    expect(source).toContain('page.on("console"');
    expect(source).toContain('page.on("pageerror"');
    expect(source).toContain('page.on("requestfailed"');
    expect(source).toContain('page.on("response"');
    expect(source).toContain("response.status() >= 400");
    expect(source).toContain("fatalWarningPattern");
    expect(source).toContain("expectedApiPaths");
    expect(source).toContain("minGraphNodes");
    expect(source).toContain("visibleErrorPatterns");
    expect(source).toContain("RELEASE_VERSION");
    expect(source).toContain("isBenignAppRouterCancellation");
    expect(source).toContain('request.resourceType() !== "fetch"');
    expect(source).toContain('requestUrl.searchParams.has("_rsc")');
    expect(source).toContain("successfulApiPaths.has(expectedPath)");
    expect(source).toContain("assertNoHorizontalOverflow");
    expect(source).toContain('import { captureSourceProvenance } from "./product-proof-provenance.mjs"');
    expect(source).toContain("await captureSourceProvenance(REPO_ROOT)");
    expect(provenanceSource).toContain('execFileAsync("git", ["status", "--porcelain"]');
    expect(provenanceSource).toContain("Release product proof requires a clean committed source tree");
    expect(source).toContain("CAPTURE_BASE_URL is not allowed for release product proof");
    expect(source).toContain("screenshotSha256");
    expect(source).not.toContain("actualPath.startsWith(expectedPath)");
    expect(source).toContain("await browser?.close()");
    expect(source).toContain("await stopServer(server)");
    expect(source).toContain("agent-bom-product-proof-");
    expect(source).toContain('spawn(process.execPath, ["server.js"]');
    expect(source).toContain('path.join(UI_ROOT, ".next", "standalone")');
    expect(source).toContain('path.join(UI_ROOT, ".next", "static")');
    expect(source).not.toContain('["run", "dev"');
    expect(graphPage).toContain("if (captureMode)");
    expect(graphPage).toContain('nextParams.set("capture", "1")');
    expect(graphPage).toContain('history.replaceState(null, "", url)');
    expect(graphPage).not.toContain("router.replace(url");
  });

  it("captures persisted pipeline telemetry and the agent lifecycle surface", () => {
    expect(source).toContain('path: "jobs-pipeline-live.png"');
    expect(source).toContain('path: "agent-lifecycle-live.png"');
    expect(source).toContain('step_id: "discovery"');
    expect(source).toContain('step_id: "output"');
    expect(source).toContain('page.route("**/v1/agents/developer-copilot/lifecycle"');
    expect(source).toContain("/6\\/6 stages complete/i");
    expect(source).toContain('pipeline.getByRole("navigation", { name: "Scan stages" }).waitFor({ state: "visible", timeout: 20_000 })');
    expect(source).toContain('await expect(pipeline.locator(".react-flow__node:visible")).toHaveCount(10, { timeout: 20_000 })');
    expect(source).toContain('await expect(pipeline.locator(".react-flow__edge")).toHaveCount(13, { timeout: 20_000 })');
  });

  it("locks current and proposed Investigation Canvas proof to both audited viewports", () => {
    expect(source).toContain('path: "investigation-canvas-current-1512x811.png"');
    expect(source).toContain('path: "investigation-canvas-proposed-1568x780.png"');
    expect(source).toContain('page: `/security-graph?lens=estate&scan=${SCAN_ID}&rollup=1&capture=1`');
    expect(source).toContain(
      'page: `/security-graph?lens=estate&scan=${SCAN_ID}&rollup=1&scenario=${SCENARIO_ID}&state=proposed&capture=1`',
    );
    expect(source).not.toContain("lens=estate&rollup=1");
    expect(source).toContain("Modeled current-state Investigation Canvas at 1512 by 811");
    expect(source).not.toContain("Observed current-state Investigation Canvas at the audited");
    expect(source).toContain("assertCaptureSnapshotScope(route.request().url(), reference ? REFERENCE_CORRELATION_ID : SCAN_ID, [body.scan_id])");
    expect(source).toContain("[body.current.scan_id, body.scenario.base_scan_id]");
    expect(source).toContain('newCapturePage("dark", { width: 1512, height: 811 })');
    expect(source).toContain('newCapturePage("light", { width: 1568, height: 780 })');
    // Fifteen scopes do not frame whole legibly at 1512x811, so the current state is the ranked overview.
    expect(source).toContain(`canvasPage.locator('[data-testid="graph-scope-overview"]').waitFor`);
    expect(source).toContain('expectedText: ["Investigation", "Agent connections", "Showing 7 assets · 6 recorded connections", "Browse inventory", "execute_command", "AWS_ROLE_SESSION", "s3-ai-training-data"]');
    expect(source).toContain("const body = reference ? structuredClone(REFERENCE_ROLLUP.rollup) : rollupResponse();");
    expect(source).not.toContain("top_level: graph.nodes.slice(0, 30)");
    expect(source).toContain('page.route("**/v1/graph/scenarios"');
    expect(source).toContain('page.route(`**/v1/graph/scenarios/${SCENARIO_ID}/comparison?**`');
    expect(source).toContain("Proposed scenario — not observed or deployed");
    expect(source).toContain('section[aria-label="Scenario comparison"]:has-text');
    expect(source).not.toContain('section[aria-label="Architecture scenario"]:has-text');
  });

  it("pins the legacy attack-path proof to its explicit canonical lens", () => {
    expect(source).toContain('page: `/security-graph?lens=attack-path&scan=${SCAN_ID}&capture=1`');
    expect(source).toContain(
      'await capture(page, `/security-graph?lens=attack-path&scan=${SCAN_ID}&capture=1`, "security-graph-live.png"',
    );
    expect(source).not.toContain('"/security-graph?capture=1"');
  });

  it("captures the reference-lab receipts and bounded evidence graph from one pinned artifact", () => {
    expect(source).toContain('path: "correlation-receipts-live.png"');
    expect(source).toContain('path: "correlation-path-live.png"');
    expect(source).toContain('path: "correlation-receipts-light-live.png"');
    expect(source).toContain('path: "correlation-path-light-live.png"');
    expect(source).toContain('path: "correlation-receipts-mobile-live.png"');
    expect(source).toContain('path: "correlation-path-mobile-live.png"');
    expect(source).toContain('presentation: "light desktop"');
    expect(source).toContain('presentation: "dark mobile"');
    expect(source).toContain('getByTestId("graph-correlation-decision")');
    expect(source).toContain("REFERENCE_LAB.capture_fixture.fix_first");
    expect(source).toContain("referenceLabActualDigest");
    expect(source).toContain("correlation_manifest_sha256");
    expect(source).toContain("capturePage.clock.setFixedTime(REFERENCE_CAPTURE_NOW)");
    expect(source).toContain('runtime_control?.policy_source !== "file"');
    expect(source).toContain("Reference evidence lab — modeled local infrastructure");
    expect(source).toContain('window.scrollTo({ top: top - offset, behavior: "instant" })');
    expect(source).toContain("assertNoHorizontalOverflow: true");
    expect(source).toContain('\'[data-testid="graph-correlation-decision"]\'');
    expect(source).not.toContain('hiddenSelectors: [\'[data-testid="correlation-primary-action"]\']');
    expect(source).toContain('getByTestId("selected-exposure-path")');
    expect(source).toContain('readySelector: \'[data-testid="security-graph-investigation"]\'');
    expect(source).toContain('rejectedText: ["Exploitable Via"]');
    // The overview's counts come from the same fold the canvas applies, never a hand-kept number.
    expect(source).toContain("const referenceOverview = foldPackageEvidence(");
    expect(source).toContain("maxGraphNodes: referenceOverview.nodes.length");
    expect(source).toContain("minFontPx: 12");
  });

  it("proves the phone correlation path as the readable hop list it opens on", () => {
    const start = source.indexOf('"correlation-path-mobile-live.png",\n      prepare');
    const block = source.slice(start, source.indexOf("await capture(", start));
    expect(block).toContain("prepareCorrelationPathList");
    expect(block).toContain('readySelector: \'[data-testid="graph-path-list"]\'');
    expect(block).toContain('"CVE-2023-4863"');
    const prepare = source.slice(source.indexOf("const prepareCorrelationPathList"), source.indexOf("};", source.indexOf("const prepareCorrelationPathList")));
    expect(prepare).not.toContain('name: "Graph"');
  });

  it("documents the route each reference-lab path proof actually captures", () => {
    const capture = fs.readFileSync(path.join(process.cwd(), "..", "docs", "CAPTURE.md"), "utf8");
    for (const image of ["correlation-path-live.png", "correlation-path-light-live.png", "correlation-path-mobile-live.png"]) {
      const entry = source.slice(source.indexOf(`path: "${image}"`));
      const page = /page: `([^`]+)`/.exec(entry)![1]!.replace("${REFERENCE_CORRELATION_ID}", "reference-evidence-correlation-v1");
      const row = capture.split("\n").find(line => line.startsWith(`| \`${image}\` |`));
      expect(row, image).toContain(`| \`${page}\` |`);
    }
  });

  it("keeps the base graph fixture from swallowing graph subroutes", () => {
    expect(source).toContain('page.route((url) => url.pathname === "/v1/graph"');
    expect(source).not.toContain('page.route("**/v1/graph?**"');
  });

  it("pins lineage proof to one exact ranked path with legibility and outcome guards", () => {
    expect(source).toContain(
      '/graph?capture=1&scan=${SCAN_ID}&path=top&layers=user,serviceAccount,role,agent,server,package,vulnerability',
    );
    expect(source).toContain('getByRole("heading", { name: "Investigation", exact: true })');
    expect(graphPage).toContain("requestedAttackPathKeyRef.current = key");
    expect(graphPage).toContain('captureModeFromLocation || searchParams.get("capture") === "1"');
    expect(graphPage).toContain("A selected path is an explicit witness");
    expect(graphPage).toContain("if (layer) layers[layer] = true");
    expect(source).toContain('maxGraphNodes: 8');
    expect(source).toContain('maxGraphEdges: 7');
    expect(source).toContain('minGraphNodeFontPx: 12');
    expect(source).toContain('minGraphEdgeLabelFontPx: 12');
    expect(source).toContain("node.offsetWidth");
    expect(graphPage).toContain('renderBand: "detail"');
    expect(graphPage).toContain("serpentinePositions(hops, hops.length, { column: 366, row: 220 })");
    expect(graphPage).toContain("Math.max(12, Math.min(20, 13 / Math.max(zoom, 0.2)))");
    expect(source).toContain('minGraphWidthFillRatio: 0.65');
    expect(source).toContain('assertEdgeLabelsClearOfNodes: true');
    expect(source).toContain('/Focused attack path/i');
    expect(source).toContain('"6 evidence hops"');
    expect(source).toContain('"Upgrade next to 15.2.3"');
    expect(source).toContain('"Open remediation plan"');
    expect(source).toContain('"Snapshot freshness"');
    expect(source).not.toContain('react-flow__controls-zoomout');
    expect(source).not.toContain('hasText: "Advanced controls"');
    expect(source).not.toContain('getByRole("option", { name: "developer-copilot"');
  });

  it("mocks the overview trend request instead of reaching an absent backend", () => {
    expect(source).toContain('page.route("**/v1/trends?**"');
    expect(source).toContain('scan_id: "scan-proof-baseline"');
    expect(source).toContain("data_points:");
  });

  it("asserts the current canonical Findings vocabulary", () => {
    expect(source).toContain('expectedText: ["Findings", "15 findings", /Reach \\/ exploit/i, /Remediation/i');
    expect(source).toContain('getByRole("heading", { name: "Findings", exact: true })');
    expect(source).toContain('getByRole("row").filter({ hasText: "CVE-2025-29927" })');
    expect(source).not.toContain('expectedText: ["Findings queue"');
  });

  it("tracks the current scan workspace proof copy", () => {
    expect(source).toContain('expectedText: ["New Scan", "What this scan collects and produces"');
    expect(source).toContain('"Read-only boundary", /Scope now/i, /Scan jobs/i');
    expect(source).toContain('expectedApiPaths: ["/v1/cloud/connections", "/v1/sources"]');
    expect(source).not.toContain("/Collector plan/i");
    expect(source).not.toContain("/Recent scans/i");
  });

  it("filters audit proof server-side and waits for identity lifecycle rows", () => {
    expect(source).toContain('url.searchParams.get("resource")');
    expect(source).toContain('"agent_identity.issued"');
    expect(source).toContain('"agent_identity.rotated"');
    expect(source).toContain('"agent_identity.revoked"');
    expect(source).toContain('url.searchParams.get("resource") === "identity"');
  });

  it("keeps path subtitles below wrapped two-line graph labels", () => {
    expect(exposurePath).toContain("titleLines.length > 1 ? 72 : 58");
  });

  it("mocks the authenticated ticket list used by remediation", () => {
    expect(source).toContain('page.route("**/v1/ticketing/tickets"');
    expect(source).toContain('schema_version: "ticketing.tickets.v1"');
  });

  it("mocks the campaign-first remediation contracts", () => {
    // The UI sends `/v1/campaigns?` with its (possibly empty) query, which a bare glob never matches.
    expect(source).toContain('page.route((url) => url.pathname === "/v1/campaigns"');
    expect(source).toContain('page.route("**/v1/campaigns/verification-queue**"');
    expect(source).toContain('schema_version: "risk-campaigns.v1"');
    expect(source).toContain('page.route("**/v1/ticketing/connections"');
  });

  it("does not present fictional identifiers as OSV advisories", () => {
    expect(findingsQueue).toMatch(/getOsvVulnerabilityUrl\((?:v|vuln)\.id\)/);
    expect(findingsQueue).not.toContain("https://osv.dev/vulnerability/${v.id}");
  });

  it("offers fix verification only when a command exists, never as filler", () => {
    expect(findingsQueue).not.toContain('"Verify unavailable"');
    expect(findingsQueue).not.toContain("No verify command");
    expect(findingsQueue).not.toContain("No scanner-provided verification command");
    expect(findingsQueue).toContain("{verify ? <VerifyFixButton command={verify} /> : null}");
  });

  it("leaves remediation cells blank instead of printing filler for unknown status", () => {
    expect(findingsQueue).not.toContain('"Status unavailable"');
  });
});
