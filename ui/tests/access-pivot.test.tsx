import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import AccessInvestigation from "@/components/access-investigation";
import { api, type GraphQueryResponse, type InventoryAssetsResponse } from "@/lib/api";

vi.mock("next/navigation", () => ({useSearchParams: () => new URLSearchParams()}));
vi.mock("@/components/auth-provider", () => ({useAuthState: () => ({session:{tenant_id:"t"}})}));
vi.mock("@/components/graph-lens-switcher", () => ({GraphLensSwitcher:()=>null}));

it("returns to the exact previous asset, direction and lens and clears history on refresh", async () => {
  const snapshot = {tenant_id:"t",scan_id:"s",snapshot_generation:"v1"};
  const assets = ["a","b"].map(id => ({id,name:"same",type:"role",relationship_count:1}));
  const buckets = {buckets:[]};
  const list=vi.spyOn(api,"getInventoryAssets").mockResolvedValue({
    ...snapshot,assets,facets:{provider:buckets,type:buckets,environment:buckets},pagination:{total:2,limit:6},
  } as unknown as InventoryAssetsResponse);
  const query=vi.spyOn(api,"queryGraph").mockImplementation(async request => ({
    ...snapshot,roots:request.roots,direction:request.direction,edges:[],
    nodes:assets.map(a=>({id:a.id,status:"active",entity_type:"role",label:a.id})),
  }) as unknown as GraphQueryResponse);
  try {
    render(<AccessInvestigation/>);
    fireEvent.click(await screen.findByTitle("b"));
    fireEvent.click(screen.getByRole("button",{name:"Outgoing"}));
    fireEvent.click(screen.getByRole("button",{name:"Configuration"}));
    fireEvent.click(screen.getByRole("button",{name:"Back to previous asset"}));
    await screen.findByText("What reaches a?");
    expect(query.mock.calls.at(-1)?.[0]).toMatchObject({scan_id:"s",snapshot_generation:"v1",roots:["a"],direction:"reverse"});
    expect(list).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByTitle("b"));
    fireEvent.click(screen.getByRole("button",{name:"Refresh inventory"}));
    await screen.findByTitle("a");
    expect(screen.queryByRole("button",{name:"Back to previous asset"})).toBeNull();
  } finally {
    vi.restoreAllMocks();
  }
});
