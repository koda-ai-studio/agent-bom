import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { installAgentScopeFixture } from "./helpers/agent-scope-fixture";

for (const theme of ["light", "dark"]) for (const width of [1440, 390]) {
  test(`Browse beyond the overview and return in ${theme} at ${width}px`, async ({page}, info) => {
    await page.setViewportSize({width, height: 1000});
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    const {graph, errors} = await installAgentScopeFixture(page);
    graph.snapshot_generation = "a".repeat(32);
    const agent = graph.nodes.find((node: {id: string}) => node.id === "agent:developer-copilot");
    const server = graph.nodes.find((node: {id: string}) => node.id === "server:filesystem");
    const link = graph.edges.find((item: {source: string; target: string}) => item.source === agent.id && item.target === server.id);
    const services = Array.from({length: 101}, (_, index) => ({...server, id: "server:build:" + index, label: "Build worker " + index}));
    const links = services.map(item => ({...link, id: "uses:" + item.id, source: agent.id, target: item.id, relationship: "uses", direction: "directed"}));
    graph.nodes.push(...services);
    graph.edges.push(...links);
    const direct = graph.edges.filter((item: {source: string; target: string}) => item.source === agent.id || item.target === agent.id);
    await page.route("**/v1/graph/incident-edges?**", route => {
      const params = new URL(route.request().url()).searchParams;
      expect(params.get("snapshot_generation")).toBe(graph.snapshot_generation);
      expect(params.get("node_id")).toBe(agent.id);
      const start = Number(params.get("cursor") ?? 0);
      const edges = direct.slice(start, start + 24);
      const ids = new Set(edges.flatMap((item: {source: string; target: string}) => [item.source, item.target]));
      const more = start + 24 < direct.length;
      return route.fulfill({json: {scan_id: graph.scan_id, snapshot_generation: graph.snapshot_generation,
        node_id: agent.id, node: agent, found: true, direction: "both", limit: 24, edges,
        nodes: graph.nodes.filter((item: {id: string}) => ids.has(item.id)), next_cursor: more ? String(start + 24) : null,
        completeness: {complete: !more, sampled: false, missing_endpoint_count: 0}}});
    });
    await page.goto(`/graph?scan=${graph.scan_id}&rollup=1`);
    const browse = page.getByRole("button", {name: "Browse direct connections"});
    await expect(browse).toBeVisible();
    const toolbar = page.getByRole("toolbar", {name: "Agent connections view"});
    const summary = toolbar.getByText(/^Showing .* assets/);
    await expect(summary).toBeVisible();
    await page.screenshot({path: info.outputPath(`overview-${theme}-${width}.png`)});
    const bounds = await summary.evaluate(el => {
      const rect = el.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(el);
      const buttons = [...el.closest('[role="toolbar"]')!.querySelectorAll("button")].map(button => button.getBoundingClientRect());
      return {
        width: rect.width,
        covered: [...range.getClientRects()].some(line => buttons.some(b =>
          line.top < b.bottom && line.bottom > b.top && line.left < b.right && line.right > b.left)),
      };
    });
    expect(bounds.covered).toBe(false);
    expect(bounds.width).toBeGreaterThanOrEqual(220);
    await browse.click();
    const panel = page.getByRole("region", {name: "Direct connections"});
    await expect(panel.getByRole("listitem")).toHaveCount(24);
    await page.screenshot({path: info.outputPath(`browse-${theme}-${width}.png`)});
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth)).toBe(true);
    for (let i = 0; i < 4; i++) await panel.getByRole("button", {name: "Next"}).click();
    await expect(panel.getByText("Build worker 100", {exact: true})).toBeVisible();
    await expect(panel.getByRole("button", {name: "Next"})).toBeDisabled();
    await panel.getByRole("button", {name: "Back to overview"}).click();
    await expect(page.getByTestId("graph-agent-evidence")).toBeVisible();
    expect(errors).toEqual([]);
  });
}
