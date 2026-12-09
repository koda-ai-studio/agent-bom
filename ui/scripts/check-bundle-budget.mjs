import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const NEXT_DIR = path.join(ROOT, ".next");
const CHUNKS_DIR = path.join(NEXT_DIR, "static", "chunks");
const BUILD_MANIFEST = path.join(NEXT_DIR, "build-manifest.json");

const BUDGETS = {
  // Includes the opt-in Sigma.js + graphology WebGL overview chunk for dense graphs.
  // Also includes the Agent BOM manifest cockpit filters used for AI visibility triage.
  // Includes the root exposure cockpit path card and operational action tiles.
  // Includes the dashboard trust-mesh topology filters and offline-state workflow.
  // Allows measured framework/runtime drift from the June 2026 UI dependency refresh.
  // Includes the parity governance cockpits for cost, identity, and drift.
  // Includes the Gateway Live Feed tab for tool-call auth, DLP, and LLM-call events.
  // Includes cost forecast/chargeback and NHI governance console panels.
  // Includes the cloud CIS benchmark drill-down (per-cloud checks + remediation) on the compliance dashboard.
  // Includes the cross-domain overview landing page entrypoint and API client contract.
  // Includes the self-service cloud-connections page + Add Cloud Account wizard.
  // Includes recurring cloud-connection scan schedules; keep small CI variance headroom.
  // Includes the repo folder/file structure graph layer icons and code-layer filters.
  // Includes measured bundler/runtime drift from the July 2026 UI dependency refresh.
  // Includes the graph drift lens (#3192) — opt-in diff overlay on the lineage canvas.
  // Includes the hosted-demo banner and connect-your-cloud CTA shown from the shared app shell.
  // Includes the runtime evidence lens (#3192/#3610) — opt-in runtime/static evidence overlay.
  // Includes the consolidated operator surfaces: connector setup, jobs DAG, compliance drill-down,
  // and graph investigation. Total counts every emitted route chunk, including lazy-loaded views.
  // Includes the New Scan scope explainer, connected-account picker, and
  // repository-surface coverage cockpit shipped with the operator workflow.
  // Raised for the light-theme tokenization — semantic token class names
  // (`text-[color:var(--text-tertiary)]`) are longer string literals than the raw
  // `zinc-*` utilities they replace, so the compiled className strings grow a few KiB.
  // Allows 4 KiB for the measured Linux/macOS output variance after adding the
  // blueprint route; both builds remain at roughly 3.3 MiB of emitted client JS.
  // Raised to 3456 KiB (~150 KiB headroom over the ~3304 KiB current build) for the
  // active UX/IA polish + feature phase (nav IA, graph, governance surfaces, and the
  // premium design-system foundation's shared-shell token classes): the near-term
  // queue of UI PRs is legitimate feature work, not bloat, and needs room.
  // The first-class AI/ML scan surface stays within that measured phase allowance.
  // Audit evidence, deploy-gate, and exposure-path parity also remain within it.
  // Includes the unified Asset Inventory section (a page per asset type —
  // packages, MCP servers, agents, cloud, identities, containers, code — driven
  // off the canonical context graph with correlated findings and a master/detail
  // split): a full new IA surface, ~12 KiB of client JS, plus small CI variance
  // headroom. Legitimate feature work, not bloat.
  // Includes the campaign command center, durable verification queue, and shared
  // investigation-lens controls. The combined Linux build measured 3511 KiB
  // (+23 KiB / 0.7% over the prior ceiling); 3536 KiB keeps bounded headroom
  // without changing the largest-chunk or shared-runtime budgets.
  // The Linux CI build now measures a few dozen bytes over the 3536 KiB ceiling
  // — measured runtime/bundler variance sitting exactly on the line with no
  // headroom, not a new feature chunk (largest-chunk and shared-runtime both
  // still pass with margin). Restore ~16 KiB of headroom to 3552 KiB so routine
  // CI variance stops failing UI Validate on backend PRs; largest-chunk and
  // shared-runtime budgets are unchanged.
  // The evidence-oriented New Scan workspace measures 3566.7 KiB on Linux,
  // 14.7 KiB above the prior ceiling (collector plan, artifact preview, and
  // recent jobs). Keep 17 KiB of bounded headroom without changing either
  // chunk ceiling.
  // Criticality ranking / crown-jewel clusters / NHI governance panels on the
  // investigation graph measured 3585.9 KiB on Linux CI — 1.9 KiB over the
  // 3584 KiB line with no headroom. Restore ~16 KiB to 3600 KiB so routine
  // bundler variance stops failing UI Validate; largest-chunk and shared-
  // runtime budgets are unchanged.
  // Connections org fan-out inventory_scope UI (scope chip + wizard copy)
  // measures 3601.0 KiB locally — 1.0 KiB over the 3600 KiB line. Restore
  // ~16 KiB to 3616 KiB so routine bundler variance stops failing UI
  // Validate; largest-chunk and shared-runtime budgets are unchanged.
  // The enterprise evidence story adds one intentionally client-rendered route
  // and measures 3633.2 KiB in Linux CI. Keep ~15 KiB of bounded headroom at
  // 3648 KiB; largest-chunk and shared-runtime budgets remain unchanged.
  // @dagrejs/dagre 3.0.0 -> 3.1.0 measures 3654.7 KiB in Linux CI — 6.7 KiB
  // over the 3648 KiB line. dagre is the layout engine behind the graph and
  // DAG views, so staying current on it is worth the space, but the overrun is
  // the LIBRARY's, not a new route of ours. Restore ~16 KiB to 3664 KiB on the
  // same terms as every raise above: bounded headroom for routine bundler
  // variance, largest-chunk and shared-runtime budgets unchanged.
  // Next 16.2.12 -> 16.3.0 measures 3678.0 KiB, 14 KiB over the 3664 KiB line.
  // The growth is the FRAMEWORK's, not a route of ours: no page was added and
  // both the largest-chunk and shared-runtime budgets still pass with margin.
  // Restore ~18 KiB of headroom on the same terms as every raise above —
  // bounded room for routine bundler variance, other budgets unchanged.
  // @tanstack/react-table 8.21.3 -> 9.1.2 measures 3739.0 KiB, 43 KiB over the
  // 3696 KiB line. v9 splits its state out into @tanstack/react-store +
  // @tanstack/store, so the growth is the LIBRARY's rather than a route of
  // ours: no page was added, and both the largest-chunk and shared-runtime
  // budgets still pass with margin (379.8/927.7 and 434.6/439.5 KiB).
  // Code-splitting the one consumer was tried first and does not help — this
  // budget totals every chunk, so moving bytes between them changes nothing.
  // Restore ~21 KiB of headroom on the same terms as every raise above.
  // The evidence-truth surfacing (explicit definition/source/scope/filters/
  // returned-total/completeness provenance on the demo-estate page) measures
  // 3760.2 KiB in Linux CI — 0.2 KiB over the 3760 KiB line with no headroom.
  // Legitimate feature copy, not bloat (the api-types additions are erased at
  // compile). Restore ~16 KiB to 3776 KiB on the same terms as every raise
  // above; largest-chunk and shared-runtime budgets are unchanged.
  // The endpoint fleet panel adds one measured 6.7 KiB route surface for
  // search, evidence-state filtering, pagination, and partial-state detail.
  // Linux CI measures 3783.0 KiB total with no new heavyweight dependency;
  // keep bounded headroom at 3792 KiB while leaving both chunk ceilings fixed.
  // Public-demo operator boundaries add the shared demo-mode guard to the
  // governance and self-posture routes. Linux CI measures 3794.0 KiB; retain
  // 14 KiB of explicit headroom at 3808 KiB without changing either per-chunk
  // ceiling or introducing a new dependency.
  // The server-backed Findings owner/SLA filters and paginated enterprise-demo
  // investigation views measure 3809.7 KiB after the evidence-truth merge.
  // They add no dependency and leave the largest/shared chunks below their
  // existing ceilings; restore 14 KiB of bounded headroom at 3824 KiB.
  // Exact merged main e8256057b already measures 3825.6 KiB, so the 3824 KiB
  // ceiling has negative headroom before this batch. The risk-first graph
  // rollup and cursor-backed gateway activity surface measure 3844.4 KiB
  // together (overview journey copy was removed; no dependency was added).
  // Keep 59.6 KiB / 1.55% bounded headroom at 3904 KiB so routine UI changes
  // do not fail on the line; largest-chunk and shared-runtime caps stay fixed.
  // The progressive-disclosure correlation journey and compact eight-hop proof
  // measure 3908.4 KiB locally (+4.4 KiB over the prior ceiling) with no new
  // dependency. Keep 11.6 KiB of bounded headroom at 3920 KiB; the largest-
  // chunk and shared-runtime caps remain unchanged.
  // Managed profile lifecycle and durable activity parsing measure 3934.1 KiB
  // on Linux CI and macOS, with no new dependency. Keep 17.9 KiB of bounded
  // headroom at 3952 KiB; largest-chunk and shared-runtime caps stay fixed.
  // The September dependency batch (including Lucide 1.42 icon data) measures
  // 3981.1 KiB versus 3936.5 KiB on main (+1.13%). Keep 18.9 KiB of headroom
  // at 4000 KiB; the largest-chunk and shared-runtime caps remain unchanged.
  // Sharing the persisted neighborhood renderer removes duplicate mesh UI.
  // Restore the 4000 KiB ceiling; shared-runtime and largest-chunk caps stay fixed.
  // Main measures 4018.6 KiB in Linux CI; the account/settings candidate
  // measures 4021.8 KiB locally. Retain 10.2 KiB of total headroom for these
  // existing and new routes; largest-chunk and shared-runtime caps stay fixed.
  // Estate changes, entity search, and finding journeys measure 4033.8 KiB
  // on Linux CI and macOS. Allow 22.2 KiB of bounded feature headroom;
  // shared-runtime and largest-chunk limits stay fixed.
  // The persona-journey work (exploit story, canonical asset icon registry,
  // owner/SLA top risks, control evidence, impact direction, phone layouts)
  // measures 4208.4 KiB on Linux CI and macOS versus 4054.5 KiB on main, with
  // no new dependency. Keep 19.6 KiB of bounded headroom at 4228 KiB;
  // shared-runtime and largest-chunk limits stay fixed.
  // The persona re-score surfaces (cross-vendor path scope, GRC control
  // evidence panel, queue-ranked top risks, in-place fix panel, agent blast
  // summary, posture-basis trend, change-issue basis) measure 4238.9 KiB
  // versus 4208.4 KiB before them, with no new dependency. Keep 17.1 KiB of
  // bounded headroom at 4256 KiB; shared-runtime and largest-chunk limits stay fixed.
  // The advisories page (affected assets for a CVE, emergency-advisory form,
  // phone cards) adds a 41.3 KiB route chunk of our own components, no new
  // dependency; code splitting cannot lower this total-of-all-chunks figure.
  // The build measures 4297.8 KiB; keep 18.2 KiB of bounded headroom at
  // 4316 KiB. Shared-runtime and largest-chunk limits stay fixed.
  // Release polish adds the busy/auto-retry state for backpressure 429s, the
  // shared offline-kind classifier, the advisory "findings reference" state and
  // the runtime snapshot/unattributed-block labels: our own code, no new
  // dependency. The clean build measures 4316.7 KiB; keep 15.3 KiB of bounded
  // headroom at 4332 KiB. Shared-runtime and largest-chunk limits stay fixed.
  // Connected cloud branches and finding disclosure measure 4336.0 KiB on
  // macOS and Linux CI; canonical investigation scope brings it to 4337.4 KiB
  // locally. These features add no dependency. Allow 6.6 KiB of headroom at
  // 4344 KiB; largest-chunk and shared-runtime ceilings remain unchanged.
  // Scoped connection previews, endpoint/MCP context, repository changes, and
  // readable path navigation measure 4366.7 KiB in Linux CI and 4366.9 KiB
  // locally before the taxonomy refresh, without adding dependencies. This
  // total includes lazy chunks; retain ~17 KiB of headroom at 4384 KiB.
  // Largest-chunk and shared-runtime ceilings remain unchanged.
  // The agent architecture route (layered map, flow, step list and detail
  // panel on the shared graph renderer) adds ~76 KiB of route chunks and
  // measures 4448.9 KiB in Linux CI, with no new dependency. Splitting the
  // shared camera and severity style into their own modules was tried and
  // measured 4480.3 KiB (more chunk overhead), so it was not kept. Keep
  // 15.1 KiB of bounded headroom at 4464 KiB; chunk ceilings stay fixed.
  // Node risk context (crown-jewel marker, node panel reasons) adds a measured
  // 3.7 KiB on top, inside the same headroom; no dependency.
  // The shared probability formatter (EPSS display) adds ~0.5 KiB inside the
  // same headroom; no dependency.
  // Server-paged Agents and MCP Catalog pages, inventory type chips, and the
  // graph readability work (attack-path lanes and label wrapping, flow-view
  // spacing and routing, graph not-found state, layout transitions and the
  // path trace) measure 4477.4 KiB locally, with no new dependency; the graph
  // branch already removed unused routing code and a one-off camera to offset
  // part of it. Keep ~18.6 KiB of bounded headroom at 4496 KiB; largest-chunk
  // and shared-runtime ceilings stay fixed.
  // The grouped full map (group, member and pager cards, frames around
  // expanded groups, orthogonal lane routing with collision-free bundle
  // labels, find-in-map and the bundle panel) measures 4500.9 KiB with no new
  // dependency, 4.9 KiB over 4496; the code is one route-level feature with
  // test-only helpers already tree-shaken, so trimming further would drop
  // requested behaviour. Raised once to 4512 KiB (~11 KiB headroom); the
  // largest-chunk and shared-runtime ceilings stay fixed.
  // Legible-fit controls on every graph canvas, the package-count scope
  // labels, and the schema 2.0 report expander used by report import measure
  // 4513.0 KiB together, with no new dependency; each fit alone, and the
  // expander already reads its field lists from the document instead of
  // carrying them. Keep ~15 KiB of bounded headroom at 4528 KiB; the
  // largest-chunk and shared-runtime ceilings stay fixed.
  // The compact layered investigation canvas (semantic-layer columns, the
  // row-placement search, smooth caption-aware link routing, the shared caption
  // geometry and the phone spine) measures 4632.0 KiB against 4516.4 KiB on
  // main, with no new dependency. Keep 16 KiB of bounded headroom at 4648 KiB;
  // the largest-chunk and shared-runtime ceilings stay fixed.
  // The exposure story (the Internet-to-finding spine, the environment boundary
  // frame and resting link verbs) measures 4648.4 KiB with no new dependency.
  // Keep ~16 KiB of bounded headroom at 4664 KiB; the largest-chunk and
  // shared-runtime ceilings stay fixed.
  // The data-ending agent path (scope breadcrumb, once-only finding disclosure,
  // path-direction hosting reads) measures 4666.0 KiB with no new dependency.
  // Keep ~14 KiB of bounded headroom at 4680 KiB; the largest-chunk and
  // shared-runtime ceilings stay fixed.
  // Tabbed path investigation and agent drawer (paged lists, one scroll) and the
  // comb-routed attack-path card measure 4680.7 KiB with no new dependency.
  // Keep ~16 KiB of bounded headroom at 4696 KiB; the largest-chunk and
  // shared-runtime ceilings stay fixed.
  // The triage findings queue (severity strip, grouping, bulk bar, row menu,
  // selection export) measures 4698.7 KiB on Linux CI with no new dependency.
  // Keep ~13 KiB of bounded headroom at 4712 KiB; the largest-chunk and
  // shared-runtime ceilings stay fixed.
  // Two 0.115.8 surfaces each add about 16 KiB with no new dependency: the
  // Inventory cryptography tab with the Crypto findings lane (4714.4 KiB alone),
  // and the finding drawer summary, graph toolbar and dense findings rows
  // (4714.8 KiB alone). Together they measure about 4731 KiB. Keep ~13 KiB of
  // bounded headroom at 4744 KiB; the largest-chunk and shared-runtime
  // ceilings stay fixed.
  // The agent path view's endpoint entry, identity reach and one-occurrence
  // findings measure 4744.1 KiB on Linux CI with no new dependency. Keep ~12 KiB
  // of bounded headroom at 4756 KiB; the largest-chunk and shared-runtime
  // ceilings stay fixed.
  totalClientJsBytes: 4_870_144,
  largestChunkBytes: 950_000,
  // The patched Next 16.4.2 runtime measures 442.1 KiB on macOS and Linux CI.
  // Keep 3.9 KiB of bounded headroom; total and largest-chunk ceilings stay fixed.
  sharedAppBytes: 456_704,
};

function listJsFiles(dir) {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listJsFiles(fullPath));
      continue;
    }
    if (entry.isFile() && fullPath.endsWith(".js")) {
      files.push(fullPath);
    }
  }
  return files;
}

function formatBytes(bytes) {
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

if (!statSync(NEXT_DIR, { throwIfNoEntry: false })) {
  console.error("Missing .next/ build output. Run `npm run build` before `npm run bundle:check`.");
  process.exit(1);
}

const chunkFiles = listJsFiles(CHUNKS_DIR);
const totalClientJsBytes = chunkFiles.reduce((sum, file) => sum + statSync(file).size, 0);
const largestChunkBytes = chunkFiles.reduce((max, file) => Math.max(max, statSync(file).size), 0);

const manifest = JSON.parse(readFileSync(BUILD_MANIFEST, "utf8"));
let sharedAppBytes = 0;
for (const file of manifest.rootMainFiles ?? manifest.pages?.["/_app"] ?? []) {
  if (!file.endsWith(".js")) continue;
  const fullPath = path.join(NEXT_DIR, file);
  sharedAppBytes += statSync(fullPath, { throwIfNoEntry: false })?.size ?? 0;
}

const checks = [
  ["total client JS", totalClientJsBytes, BUDGETS.totalClientJsBytes],
  ["largest chunk", largestChunkBytes, BUDGETS.largestChunkBytes],
  ["shared app runtime", sharedAppBytes, BUDGETS.sharedAppBytes],
];

let failed = false;
for (const [label, actual, budget] of checks) {
  const status = actual > budget ? "FAIL" : "PASS";
  console.log(`${status} ${label}: ${formatBytes(actual)} / budget ${formatBytes(budget)}`);
  if (actual > budget) failed = true;
}

if (failed) {
  console.error("UI bundle budget exceeded. Reduce client bundle size or intentionally raise the checked-in budget.");
  process.exit(1);
}
