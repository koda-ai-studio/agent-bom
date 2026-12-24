import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { installAgentScopeFixture } from "./helpers/agent-scope-fixture";

for (const width of [1440, 390]) {
  test(`Trace a credential finding and return without another graph query at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 940 });
    const { graph, queries, errors } = await installAgentScopeFixture(page);
    const root = "agent:developer-copilot", server = "server:filesystem";
    const uses = graph.edges.find((e: { source: string; target: string }) => e.source === root && e.target === server);
    const receipt = { tier: "derived", rule_id: "AGENT_REACHES_PRIVILEGED", finding_id: "issue-1",
      owner_node_id: root, runtime_reachability_verified: false };
    Object.assign(uses, { direction: "directed", source_scan_id: graph.scan_id, traversable: true, evidence: { tier: "static_scan" } });
    graph.nodes.push(
      { ...graph.nodes[0], id: "ref", label: "PROJECT_KEY", entity_type: "credential",
        attributes: { source_ids: { env_key: "PROJECT_KEY", server_id: server } } },
      { ...graph.nodes[0], id: "issue", label: "Credential finding", status: "active", entity_type: "misconfiguration",
        attributes: { ...receipt, credential_node_ids: ["ref"], assessment_basis: "graph_topology" } },
    );
    graph.edges.push({ ...uses, id: "binding", source: server, relationship: "exposes_cred", target: "ref" },
      ...[root, "ref"].map(source => ({ ...uses, id: source + "-issue", source, target: "issue", relationship: "vulnerable_to", evidence: receipt })));
    await page.goto(`/graph?scan=${graph.scan_id}&rollup=1`);
    const trigger = page.getByRole("button", { name: "Trace credential exposure" });
    await expect(trigger).toBeVisible();
    const reads = queries.length;
    await trigger.click();
    const investigation = page.getByRole("region", { name: "Credential investigation" });
    await expect(investigation.getByText("PROJECT_KEY", { exact: true })).toBeVisible();
    await expect(investigation.getByText("Runtime use unverified")).toBeVisible();
    await investigation.getByText("Inspect recorded relationships").click();
    await expect(investigation.getByText("exposes_cred")).toBeVisible();
    expect(await investigation.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    await investigation.getByRole("button", { name: "Back to connections" }).click();
    await expect(trigger).toBeVisible();
    expect(queries).toHaveLength(reads);
    expect(errors).toEqual([]);
  });
}
