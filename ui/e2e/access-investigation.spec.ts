import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";
import { installAgentScopeFixture } from "./helpers/agent-scope-fixture";

for (const width of [390, 1440]) {
  test(`access paths keep the selected snapshot and direction at ${width}px`, async ({page}) => {
    await page.setViewportSize({width, height: 940});
    const { graph, errors } = await installAgentScopeFixture(page);
    const scope = { scan_id: graph.scan_id, tenant_id: graph.tenant_id, snapshot_generation: "v1" };
    const nodes = ["workload", "role", "bucket"].map(id => ({
      id, label: id, entity_type: id === "role" ? "role" : "cloud_resource", status: "active",
      dimensions: { cloud_provider: "aws" }, attributes: { account_id: "123456789012" },
    }));
    const edges = ["assumes", "can_access"].map((relationship, i) => ({
      id: relationship, relationship, source: nodes[i]!.id, target: nodes[i+1]!.id,
      direction: "directed", traversable: true, source_scan_id: scope.scan_id,
      evidence: { freshness: "fresh", tier: "modeled_infrastructure" },
    }));
    const buckets = { buckets: [] };
    await page.route("**/v1/inventory/assets**", route => route.fulfill({json:{
      ...scope, assets: [{ id:"bucket", name:"bucket", type:"cloud_resource", relationship_count:1 }],
      facets:{ provider:buckets, type:buckets, environment:buckets }, pagination:{ limit:6, total:1 },
    }}));
    const requests: unknown[] = [];
    await page.route("**/v1/graph/query", route => {
      const request = route.request().postDataJSON();
      requests.push(request);
      return route.fulfill({json:{
        ...scope, nodes, edges, roots: request.roots, direction: request.direction,
        snapshot_generation: request.direction === "reverse" ? "v1" : "v2",
        stats:{ analysis_status:{ effective_permissions:{ status:"limited", observed:{ incomplete_principals:2 } } } },
      }});
    });
    await page.goto(`/security-graph?lens=access&scan=${graph.scan_id}`);
    const trace = page.getByRole("region",{name:"Access investigation"});
    await expect(trace.getByText("Path 1 of 2")).toBeVisible();
    await expect(trace).toContainText("2 incomplete principals");
    expect(requests[0]).toMatchObject({roots:["bucket"], scan_id:graph.scan_id, snapshot_generation:"v1", direction:"reverse"});
    await expect(trace.getByRole("link",{name:"Target findings"})).toHaveAttribute("href",`/findings?scan=${graph.scan_id}&asset=bucket`);
    await trace.getByRole("button", {name:/Inspect link 1/}).click();
    await expect(trace.getByText("1 · workload → role")).toBeVisible();
    await trace.getByRole("button", {name:"Show all links"}).click();
    await expect(trace.getByText("2 · role → bucket")).toBeVisible();
    await trace.getByRole("button", {name:"Activity"}).click();
    await expect(trace.getByText(/No runtime record/)).toHaveCount(2);
    await trace.getByRole("button", {name:"Source evidence"}).click();
    expect(requests).toHaveLength(1);
    expect(await trace.evaluate(el => el.scrollWidth <= el.clientWidth+1)).toBeTruthy();
    await trace.getByRole("button",{name:"Next path"}).click();
    await expect(trace.getByText("workload",{exact:true})).toHaveCount(0);
    await trace.getByRole("button",{name:"Outgoing"}).click();
    await expect(trace.getByRole("alert")).toContainText("unavailable");
    await expect(trace.getByRole("link")).toHaveCount(0);
    expect(errors).toEqual([]);
  });
}

for (const width of [390,1440]) {
  test(`compare access branches and review the selected grant at ${width}px`,async ({page})=>{
    await page.setViewportSize({width,height:690});
    const {graph,errors}=await installAgentScopeFixture(page);
    const scope={scan_id:graph.scan_id,tenant_id:graph.tenant_id,snapshot_generation:"v1"};
    const nodes=["bucket","reader","writer","release","batch","support","finance"].map(id=>({
      id,label:id,entity_type:"role",status:"active",attributes:{account_id:"account-"+id},
    }));
    const edges=[["release","writer"],["batch","reader"],["writer","bucket"],["reader","bucket"],["support","bucket"],["finance","bucket"]].map(([source,target],i)=>({
      source,target,id:String(i),source_scan_id:scope.scan_id,relationship:i<2?"assumes":"can_access",
      direction:"directed",traversable:true,evidence:{freshness:"fresh",tier:"recorded",source:"policy-"+i,action:"action-"+i},
    }));
    const buckets={buckets:[]};
    await page.route("**/v1/inventory/assets**",route=>route.fulfill({json:{...scope,
      assets:[{id:"bucket",name:"bucket",type:"cloud_resource",relationship_count:2}],
      facets:{provider:buckets,type:buckets,environment:buckets},pagination:{limit:6,total:1},
    }}));
    let reads=0;
    await page.route("**/v1/graph/query",route=>{
      reads++;
      return route.fulfill({json:{...scope,nodes,edges,roots:["bucket"],direction:"reverse"}});
    });
    await page.goto(`/security-graph?lens=access&scan=${graph.scan_id}`);
    const trace=page.getByRole("region",{name:"Access investigation"});
    const map=trace.getByRole("group",{name:width===390?"Branch overview":"Branch map"});
    await expect(map.getByRole("button",{name:/Inspect link/})).toHaveCount(6);
    await map.getByRole("button",{name:/reader → bucket/}).click();
    await expect(trace.getByText("policy-3",{exact:true})).toBeInViewport();
    // Return to the mode switch as a user would after reading a link on a narrow screen.
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
    await trace.getByRole("button",{name:"Defend",exact:true}).click();
    await expect(trace.getByText("action-3",{exact:true}).first()).toBeVisible();
    await expect(trace.getByText("Read-only · No policies changed",{exact:true})).toBeInViewport();
    await expect(trace.getByText("policy-3",{exact:true})).toHaveCount(0);
    await trace.getByRole("button",{name:"Hide graph"}).click();
    await expect(map).toHaveCount(0);
    await expect(trace.getByText("Read-only · No policies changed")).toBeVisible();
    await trace.getByRole("button",{name:"Show graph"}).click();
    await trace.getByRole("button",{name:"Hide details"}).click();
    await expect(trace.getByRole("complementary",{name:"Path inspector"})).toHaveCount(0);
    await trace.getByRole("button",{name:"Show details"}).click();
    await expect(trace.getByText("Read-only · No policies changed")).toBeInViewport();
    await trace.getByRole("button",{name:"Selected path"}).click();
    await expect(trace.getByText("writer",{exact:true})).toHaveCount(0);
    expect(await trace.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBeTruthy();
    expect(reads).toBe(1);
    expect(errors).toEqual([]);
  });
}

for (const theme of ["light", "dark"]) for (const width of [390, 1440]) {
  test(`a shared server only traces back to the configuring agent at ${width}px in ${theme}`, async ({page}, info) => {
    await page.addInitScript(value => localStorage.setItem("agent-bom-theme", value), theme);
    await page.setViewportSize({width, height: 940});
    const {graph, errors} = await installAgentScopeFixture(page);
    const scope = {scan_id: graph.scan_id, tenant_id: graph.tenant_id, snapshot_generation: "v1"};
    const nodes = [
      ["owner", "Deploy agent", "agent"], ["peer", "Review agent", "agent"],
      ["shared", "Build server", "server"], ["ref", "Credential reference", "credential"],
    ].map(([id, label, entity_type]) => ({id, label, entity_type, status: "active", dimensions: {}, attributes: {}}));
    const edges = [
      ["owner", "shared", "uses"], ["peer", "shared", "uses"], ["shared", "ref", "exposes_cred"],
    ].map(([source, target, relationship]) => ({
      id: source, source, target, relationship, direction: "directed", traversable: true, source_scan_id: scope.scan_id,
      evidence: {freshness: "fresh", tier: "static_scan", ...(source === "shared" ? {configured_by: ["owner"]} : {})},
    }));
    const empty = {buckets: []};
    await page.route("**/v1/inventory/assets**", route => route.fulfill({json: {
      ...scope, assets: [{id: "ref", name: "Credential reference", type: "credential", relationship_count: 1}],
      facets: {provider: empty, type: empty, environment: empty}, pagination: {limit: 6, total: 1},
    }}));
    await page.route("**/v1/graph/query", route => {
      const {roots, direction} = route.request().postDataJSON();
      return route.fulfill({json: {...scope, nodes, edges, roots, direction, stats: {}}});
    });
    await page.goto(`/security-graph?lens=access&scan=${graph.scan_id}`);
    const trace = page.getByRole("region", {name: "Access investigation"});
    await trace.getByRole("button", {name: "Configuration", exact: true}).click();
    await expect(trace).toContainText("Some credential links stop at the server");
    await expect(trace).toContainText("Deploy agent");
    await expect(trace).toContainText("Path 1 of 2");
    await expect(trace).not.toContainText("Review agent");
    expect(await trace.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await page.screenshot({path: info.outputPath(`shared-${theme}-${width}.png`)});
    expect(errors).toEqual([]);
  });
}
