import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AccessTrace } from "@/components/access-trace";
import { api, type GraphQueryResponse, type InventoryAssetsResponse } from "@/lib/api";

const page = {scan_id:"audit", tenant_id:"t", snapshot_generation:"generation"} as InventoryAssetsResponse;
function data(reverse:boolean) {
  const ids = ["agent","prod","backups","data","denied"];
  return {
    ...page, roots:[reverse?"data":"agent"], direction:reverse?"reverse":"forward",
    nodes:ids.map(id=>({id,label:id,entity_type:"role",status:"active",attributes:{account_id:"acct-"+id}})),
    edges:[["agent","prod"],["agent","backups"],["prod","data"],["backups","data"],["denied","data"]].map(([source,target],i)=>({
      id:"link"+i,source,target,relationship:i<2?"assumes":"can_access",source_scan_id:"audit",traversable:true,
      direction:"directed", evidence:{freshness:"fresh",source:"policy-"+i,decision:i===4?"deny":"allow",action:"action-"+i},
    })),
  } as unknown as GraphQueryResponse;
}
afterEach(()=>{ cleanup();vi.restoreAllMocks(); });
it.each([true,false])("draws two directed branches, isolates a grant and reviews the other route (reverse %s)",async reverse=>{
  const graph=data(reverse);
  const request=vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root={graph.roots[0]!} reverse={reverse} family="Access" select={vi.fn()}/>);
  const map=within(await screen.findByRole("group",{name:"Branch map"}));
  expect(map.getAllByRole("button",{name:/Inspect link/})).toHaveLength(4);
  expect(map.queryByText("denied")).toBeNull();
  expect(map.getByText(/acct-prod/)).toBeVisible();
  fireEvent.click(map.getByRole("button",{name:/backups → data/}));
  expect(screen.getByText("policy-3")).toBeVisible();
  expect(screen.queryByText("policy-2")).toBeNull();
  fireEvent.click(screen.getByRole("button",{name:"Defend"}));
  expect(screen.getByText(/action-3/,{selector:"b"})).toBeVisible();
  expect(screen.getByText(/1 other route/)).toBeVisible();
  expect(screen.getByText(/read.only/i)).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Scan"}));
  fireEvent.click(screen.getByRole("button",{name:"Selected path"}));
  expect(screen.queryByRole("group",{name:"Branch map"})).toBeNull();
  expect(screen.queryByText("prod")).toBeNull();
  expect(request).toHaveBeenCalledTimes(1);
});

it("does not advertise a permission summary as a second way around its own grant",async()=>{
  const graph=data(true);
  graph.edges = graph.edges.filter(e=>e.id==="link0" || e.id==="link2");
  graph.edges.push({...graph.edges[1]!,id:"summary",relationship:"has_permission",source:"agent",
    evidence:{freshness:"fresh",tier:"derived",source:"effective-permissions",
      permission_derivation:{paths:[{source_edge_ids:["link0","link2"]}]}}});
  vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root="data" reverse family="Access" select={vi.fn()}/>);
  fireEvent.click(await screen.findByRole("button",{name:"Defend"}));
  expect(screen.queryByText(/other route/)).toBeNull();
  expect(screen.getByText(/Path 1 of 2/)).toBeVisible();
});

it("starts on the first page and groups siblings without inventing links",async()=>{
  const graph=data(true);
  for (let i=0;i<6;i++) {
    const id="peer"+i;
    graph.nodes.push({...graph.nodes[0]!,id,label:id});
    graph.edges.push({...graph.edges[2]!,id:"a"+i,source:id,evidence:{...graph.edges[2]!.evidence}});
  }
  Object.assign(graph.edges[2]!.evidence!, {authorization_decisions:[{decision:"allow",action:"storage.get",binding_ids:["limited-reader"]}]});
  vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root="data" reverse family="Access" select={vi.fn()}/>);
  const map=within(await screen.findByRole("group",{name:"Branch map"}));
  expect(screen.getByText(/Branches 1–4 of 8/)).toBeVisible();
  fireEvent.click(map.getByRole("button",{name:/prod → data/}));
  fireEvent.click(screen.getByRole("button",{name:"Defend"}));
  expect(screen.getByText(/storage.get/)).toBeVisible();
  expect(screen.getByText(/limited-reader/)).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Next branches"}));
  expect(screen.getByText(/Branches 5–8 of 8/)).toBeVisible();
  expect(screen.queryByText(/limited-reader/)).toBeNull();
});
