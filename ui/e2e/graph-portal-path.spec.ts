import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { installAgentScopeFixture } from "./helpers/agent-scope-fixture";
import { attackPathKey } from "../lib/attack-paths";

for (const theme of ["light", "dark"]) for (const width of [1440, 390]) test(`Find a path offers the exposed portal CVE route ${theme} ${width}`, async ({page}, info) => {
  await page.setViewportSize({width, height: 1000});
  await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
  const {graph, errors} = await installAgentScopeFixture(page);
  const route = graph.attack_paths.find((path: {source: string}) => path.source === "container:copilot-portal");
  expect(route).toBeDefined();
  await page.goto(`/security-graph?scan=${graph.scan_id}&selected_path=${encodeURIComponent(attackPathKey(route))}`);
  const canvas = page.getByTestId("attack-path-graph-canvas");
  await expect(canvas).toBeVisible();
  await expect(page.getByText("Ranked paths are ready; fix guidance is temporarily unavailable.", {exact: true})).toHaveCount(0);
  for (const label of ["Internet", "copilot-portal:2.4.0", "next@15.2.2", "CVE-2025-29927", "Developer Copilot"])
    await expect(canvas.getByText(label, {exact: true}).first()).toBeVisible();
  await expect(canvas.getByText("prod-ai-admin", {exact: true})).toHaveCount(0);
  await expect(canvas.getByText("Not a hop", {exact: true})).toHaveCount(0);
  await expect(page.getByText(/Internet exposure source: recorded internet_exposed flag on/)).toBeVisible();
  await expect(canvas.locator('[data-recorded-boundary]')).toHaveCount(0);
  await expect(canvas.locator('[data-role="entry"]')).toContainText("copilot-portal:2.4.0");
  await expect(canvas.locator('[data-role="target"]')).toContainText("CVE-2025-29927");
  await expect(canvas.locator("[data-internet-globe]")).toBeVisible();
  const inks = await canvas.locator("[data-node-glyph]:not([data-tone=exposure])").evaluateAll(nodes =>
    nodes.map(node => ({icon: getComputedStyle(node).color, rim: getComputedStyle(node).borderTopColor})));
  expect(new Set(inks.map(ink => ink.icon)).size).toBe(4);
  expect(inks.every(ink => ink.icon === ink.rim)).toBe(true);
  if (width === 1440) {
    await expect(canvas.locator("[data-path-hop-label]")).toHaveCount(2);
    // A branch between adjacent columns must never loop back around the entry.
    const branch = canvas.locator('.react-flow__edge-path');
    await expect(branch).toHaveCount(4);
    const backtracks = await branch.evaluateAll(lines => lines.some(line => {
      const path = line as SVGPathElement;
      const length = path.getTotalLength();
      const from = path.getPointAtLength(0).x, to = path.getPointAtLength(length).x;
      const bounds = path.getBBox();
      return bounds.x < Math.min(from, to) - 1 || bounds.x + bounds.width > Math.max(from, to) + 1;
    }));
    expect(backtracks).toBe(false);
  }
  await expect(page.locator('[data-scope-breadcrumb]')).toHaveText("AWS prod account › prod-ai-control-plane › eks-ai-runtime");
  await expect(page.getByText("2/2 relationships have source evidence", {exact: true})).toBeVisible();
  await expect(page.getByText("Full-path assessment: not recorded")).toBeVisible();
  await expect(page.getByText(/0 agents on this path/)).toHaveCount(0);
  await expect(canvas.locator('[data-node-badge="findings"]')).toHaveCount(0);
  await expect(canvas.locator('marker[markerUnits="userSpaceOnUse"]')).toHaveCount(4);
  await expect(canvas.getByText("CVE-2025-29927", {exact: true})).toHaveCount(1);
  await page.screenshot({path: info.outputPath(`portal-cve-${theme}-${width}.png`), fullPage: false});
  expect(errors).toEqual([]);
});

for (const theme of ["light", "dark"]) for (const width of [1440, 390]) test(`Recorded scope stays readable through the cluster in ${theme} at ${width}px`, async ({page}, info) => {
  await page.setViewportSize({width, height: 1000});
  await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
  const {graph, errors} = await installAgentScopeFixture(page);
  const provider = graph.nodes.find((item: {id: string}) => item.id === "provider:aws-prod");
  provider.label = "AWS";
  const workload = graph.nodes.find((item: {id: string}) => item.id === "container:copilot-portal");
  workload.dimensions = {...workload.dimensions, environment: "prod"};
  Object.assign(workload.attributes, {account_id: "123456789012", cloud_service: "EKS", cloud_provider: "aws", cloud_provider_basis: "inherited:cluster",
    cloud_provider_source: {entity_type: "cluster", label: "eks-ai-runtime"}});
  const agent = graph.nodes.find((item: {id: string}) => item.id === "agent:developer-copilot");
  agent.attributes.agent_type = "vscode-copilot";
  graph.nodes.push({...provider, id: "org:example", entity_type: "org", label: "Example Engineering"},
    {...provider, id: "account:example", entity_type: "account", label: "Production Services"});
  const link = graph.edges.find((edge: {source: string; target: string}) => edge.source === provider.id && edge.target === "env:prod-ai");
  link.source = "account:example";
  graph.edges.push({...link, id: "provider-org", source: provider.id, target: "org:example"},
    {...link, id: "org-account", source: "org:example", target: "account:example"});
  const route = graph.attack_paths.find((path: {source: string}) => path.source === "container:copilot-portal");
  await page.goto(`/security-graph?scan=${graph.scan_id}&selected_path=${encodeURIComponent(attackPathKey(route))}`);
  const crumb = page.locator("[data-scope-breadcrumb]");
  await expect(crumb).toHaveText("AWS › Example Engineering › Production Services › prod-ai-control-plane › eks-ai-runtime");
  await expect(page.getByTestId("attack-path-graph-canvas")).toBeVisible();
  const canvas = page.getByTestId("attack-path-graph-canvas");
  const badges = canvas.locator("[data-graph-source-badge]");
  await expect(badges).toHaveCount(2);
  await expect(canvas.locator('[data-agent-source="aws"]')).toHaveAttribute("data-provider-basis", "inherited");
  await expect(canvas.locator('[data-agent-source="copilot"]')).toHaveAttribute("data-provider-basis", "declared");
  await expect(canvas.getByText("VS Code Copilot", {exact: true})).toHaveCount(0);
  const aws = canvas.locator('[data-agent-source="aws"]');
  await expect(aws).toHaveAccessibleName(/AWS.*inherited.*eks-ai-runtime/);
  await expect.poll(() => badges.evaluateAll(marks => marks.every(mark => (mark.querySelector("img")?.naturalWidth ?? 0) > 0))).toBe(true);
  expect(await badges.evaluateAll(marks => marks.every(mark => {
    const box = mark.getBoundingClientRect();
    const glyph = mark.closest("[data-node-glyph]")!.getBoundingClientRect();
    return box.left >= glyph.left + glyph.width * 0.75 && box.top < glyph.top && box.bottom > glyph.top;
  }))).toBe(true);
  await page.screenshot({path: info.outputPath(`hierarchy-${theme}-${width}.png`)});
  const tip = page.getByRole("tooltip");
  await aws.hover();
  await expect(tip).toContainText("AWS");
  await expect(tip).toContainText("Service: EKS");
  await expect(tip).toContainText("Account: 123456789012");
  await expect(tip).toContainText("Environment: prod");
  await page.mouse.move(0, 0);
  await expect(tip).toHaveCount(0);
  await canvas.locator('[data-agent-source="copilot"]').focus();
  await expect(tip).toContainText("VS Code Copilot");
  await expect(tip).not.toContainText("123456789012");
  await page.keyboard.press("Escape");
  await expect(tip).toHaveCount(0);
  expect(await crumb.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth)).toBe(true);
  expect(errors).toEqual([]);
});
