import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AccessInventory } from "@/components/access-inventory";
import { AssetCard } from "@/components/access-map";
import type { InventoryAssetsResponse } from "@/lib/api";
import type { UnifiedNode } from "@/lib/graph-schema";

it("keeps finding rollups and pivots scoped to the asset, with a local brand mark only for known providers",()=>{
  const select=vi.fn();
  const empty={buckets:[]};
  const page={
    scan_id:"cloud-scan", pagination:{total:101,limit:20},
    facets:{type:empty,provider:empty,environment:empty},
    assets:[
      {id:"role:a",type:"role",name:"reader",provider:"aws",relationship_count:3,finding_summary:{total:7,ids:["one"],top_severity:"high"}},
      {id:"role:b",type:"role",name:"reader",provider:"other",relationship_count:0},
    ],
  } as unknown as InventoryAssetsResponse;
  render(<AccessInventory page={page} selection={{provider:"",type:"",environment:"",search:"",cursors:[]}}
    update={vi.fn()} focus={undefined} select={select}/>);
  expect(screen.getByText("101 matching assets")).toBeVisible();
  expect(screen.getByRole("link",{name:/7 findings.*high/i})).toHaveAttribute("href","/findings?scan=cloud-scan&asset=role%3Aa");
  expect(screen.queryByText("0 findings")).toBeNull();
  expect(screen.getByAltText("aws logo")).toHaveAttribute("src","/logos/aws.svg");
  fireEvent.click(screen.getByTitle("role:b"));
  expect(select).toHaveBeenCalledWith("role:b");
  render(<AssetCard root="x" node={{id:"a",entity_type:"role",label:"reader",attributes:{cloud_provider:"azure"}} as unknown as UnifiedNode} select={select}/>);
  expect(screen.getByAltText("azure logo")).toHaveAttribute("src","/logos/azure.svg");
});

it("shows account and region on a compact role, with broad privilege labeled as an estimate",()=>{
  render(<AssetCard root="r" select={vi.fn()} node={{id:"r",entity_type:"role",label:"batch",attributes:{
    cloud_provider:"aws",account_id:"123456789012",region:"us-east-1",privilege_level:"write"
  }} as unknown as UnifiedNode}/>);
  expect(screen.getByText(/123456789012 · us-east-1/)).toBeVisible();
  expect(screen.getByText(/write estimate/i)).toBeVisible();
});
