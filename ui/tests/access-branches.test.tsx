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

it("reviews direct assignments without requesting a traversable access path", async () => {
  const graph = data(true);
  const rows = Array.from({length:4},(_,i) => ({
    provider:"azure", role_id:"role-"+i, role_name:"Reader "+i,
    conditional:i===0, binding_id:"assignment-"+i, scope:"/subscriptions/team"
  }));
  graph.edges = graph.edges.slice(2,4).map((edge,i)=>({
    ...edge, relationship:"role_binding", traversable:false,
    evidence:{source:"cloud-role-binding", tier:"recorded",freshness:"fresh",grant_receipts:i?rows.slice(1,2):rows},
  })) as typeof graph.edges;
  Object.assign(graph.nodes[3]!, {entity_type:"account", dimensions:{surface:"identity"}});
  const request=vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root="data" reverse family="Bindings" select={vi.fn()}/>);
  const map=within(await screen.findByRole("group",{name:"Branch map"}));
  expect(request).toHaveBeenCalledWith(expect.objectContaining({
    traversable_only:false, max_depth:1, relationship_types:["role_binding"],
  }),expect.anything());
  expect(map.getByText("account")).toBeVisible();
  expect(map.getByText("4 roles")).toHaveStyle({top:"37.5%"});
  expect(map.getByText("Reader 1")).toHaveStyle({top:"62.5%"});
  expect(map.getByText("4 roles")).toBeVisible();
  expect(map.getByText("Reader 1")).toBeVisible();
  const records=within(screen.getByRole("region",{name:"Recorded assignments"}));
  expect(screen.queryByText(/Open Access control/)).toBeNull();
  expect(records.getByText(/Conditional/)).toBeVisible();
  fireEvent.click(records.getByRole("button",{name:"Next roles"}));
  expect(records.getByText(/Reader 3/)).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Defend"}));
  expect(screen.getByText(/Open Access control/)).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Next path"}));
  expect(screen.queryByRole("region",{name:"Recorded assignments"})).toBeNull();
  fireEvent.click(screen.getByRole("button",{name:"Roles"}));
  expect(screen.queryByText(/Open Access control/)).toBeNull();
  expect(screen.getByText(/1 recorded role/)).toBeVisible();
});

it("collapses the inspector, reopens a selected link and keeps its context across views",async()=>{
  const request=vi.spyOn(api,"queryGraph").mockResolvedValue(data(true));
  render(<AccessTrace page={page} root="data" reverse family="Access" select={vi.fn()}/>);
  const map=within(await screen.findByRole("group",{name:"Branch map"}));
  fireEvent.click(screen.getByRole("button",{name:"Hide details"}));
  expect(screen.queryByRole("group",{name:"Path details"})).toBeNull();
  expect(screen.getByRole("button",{name:"Show details"})).toHaveAttribute("aria-expanded","false");
  fireEvent.click(map.getByRole("button",{name:/backups → data/}));
  expect(screen.getByText("policy-3")).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Hide graph"}));
  expect(screen.queryByRole("group",{name:"Branch map"})).toBeNull();
  expect(screen.getByText("policy-3")).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Show graph"}));
  expect(screen.getByRole("group",{name:"Branch map"})).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Activity"}));
  expect(screen.getAllByText(/No runtime record/)).toHaveLength(1);
  fireEvent.click(screen.getByRole("button",{name:"Show all links"}));
  expect(screen.getAllByText(/No runtime record/)).toHaveLength(2);
  expect(request).toHaveBeenCalledTimes(1);
});

it("reviews EC2 profile membership separately from runtime access",async()=>{
  const graph=data(false);
  graph.edges=[graph.edges[0]!];
  Object.assign(graph.edges[0]!.evidence!,{reason:"ec2_instance_profile",instance_profile_arn:"profile-reference"});
  vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root="agent" reverse={false} family="Access" select={vi.fn()}/>);
  expect(await screen.findByText("profile-reference")).toBeVisible();
  fireEvent.click(screen.getByRole("button",{name:"Defend"}));
  expect(screen.getByText(/EC2 instance profile/)).toBeVisible();
  expect(screen.getByText(/does not prove role use/)).toBeVisible();
});

it("explains account placement without suggesting removal of a group grant", async () => {
  const graph = data(false);
  graph.edges = [graph.edges[0]!];
  graph.edges[0]!.relationship = "member_of";
  graph.edges[0]!.evidence = {source:"cloud-inventory", freshness:"fresh"};
  Object.assign(graph.nodes[1]!,{entity_type:"account"});
  vi.spyOn(api,"queryGraph").mockResolvedValue(graph);
  render(<AccessTrace page={page} root="agent" reverse={false} family="Configuration" select={vi.fn()}/>);
  fireEvent.click(await screen.findByRole("button",{name:"Defend"}));
  expect(screen.getByText(/account membership alone/i)).toBeVisible();
  expect(screen.queryByText(/remove unnecessary access/i)).toBeNull();
});
