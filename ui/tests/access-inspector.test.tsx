import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AccessTrace } from "@/components/access-trace";
import { api, type GraphQueryResponse, type InventoryAssetsResponse } from "@/lib/api";

const page = { scan_id:"s", tenant_id:"org", snapshot_generation:"rev" } as InventoryAssetsResponse;

it("explains a grant in place and keeps a policy decision distinct from runtime evidence", async () => {
  const request = vi.spyOn(api, "queryGraph").mockResolvedValue({
    ...page, direction:"reverse", roots:["data"],
    nodes: ["role","data"].map(id => ({id, label:id, entity_type:"role", status:"active", attributes:{}})),
    edges: [{id:"e", source:"role", target:"data", relationship:"can_access", direction:"directed",
      traversable:true, source_scan_id:"s", evidence:{tier:"modeled_infrastructure", source:"iam", freshness:"fresh", decision:"allow", action:"read"}}],
  } as unknown as GraphQueryResponse);
  try {
    render(<AccessTrace page={page} root="data" reverse family="Access" select={vi.fn()}/>);
    fireEvent.click(await screen.findByRole("button", {name:/Inspect link 1/}));
    expect(screen.getByText("read")).toBeVisible();
    expect(screen.getByText("iam")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name:"Activity" }));
    expect(screen.getByText(/No runtime record/)).toBeVisible();
    expect(screen.getByRole("link", {name:/Target findings/})).toHaveAttribute("href","/findings?scan=s&asset=data");
    expect(request).toHaveBeenCalledTimes(1);
  } finally {
    request.mockRestore();
  }
});

it("keeps observed counts, timestamps and receipt limits on the selected link", async () => {
  const request = vi.spyOn(api, "queryGraph").mockResolvedValue({
    ...page, direction:"reverse", roots:["data"],
    nodes: ["role","data"].map(id => ({id, label:id, entity_type:"role", status:"active", attributes:{}})),
    edges: [{id:"r", source:"role", target:"data", relationship:"can_access", direction:"directed",
      traversable:true, source_scan_id:"s", evidence:{freshness:"fresh", runtime_receipts_truncated:true,
        runtime_receipts:[{source:"audit",event_id:"event-x", observed_at:"2026-12-20T10:00:00Z", success_count:2, failure_count:1, count:3}]}}],
  } as unknown as GraphQueryResponse);
  try {
    render(<AccessTrace page={page} root="data" reverse family="Access" select={vi.fn()}/>);
    fireEvent.click(await screen.findByRole("button", {name:"Activity"}));
    expect(screen.getByText("event-x")).toBeVisible();
    expect(screen.getByText("2026-12-20T10:00:00Z")).toBeVisible();
    expect(screen.getByText("Succeeded").nextSibling).toHaveTextContent("2");
    expect(screen.getByText("Failed").nextSibling).toHaveTextContent("1");
    expect(screen.getByText(/Partial activity/)).toBeVisible();
  } finally {
    request.mockRestore();
  }
});
