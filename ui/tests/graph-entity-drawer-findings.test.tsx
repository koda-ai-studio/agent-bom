import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "@/lib/api";
import { GraphEntityDrawer } from "@/components/graph-entity-drawer";
import type { LineageNodeData } from "@/components/lineage-nodes";
import { withFindingDrilldowns } from "@/lib/graph-finding-disclosure";
import type { Node } from "@xyflow/react";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ loading: false, session: { tenant_id: "test", role: "analyst" } }) }));
afterEach(() => { vi.restoreAllMocks(); });

const aggregate = { issue_count: 24, finding_occurrence_count: 24, descendant_count: 1, by_type: {}, severity_counts: { high: 24 }, worst_severity: "high",
  worst_severity_rank: 4, internet_exposed: false, exposed_count: 0, toxic_count: 0, toxic_combo: false };
const axios = { label: "axios@0.21.1", nodeType: "package", findingAggregate: aggregate, attributes: { node_id: "pkg:axios" } } as unknown as LineageNodeData;

function scopePage() {
  return vi.spyOn(api, "getGraphScopeFindings").mockResolvedValue({
    scan_id: "scan-one", node_id: "pkg:axios", total: 24, snapshot_generation: "g1", finding_revision: "r1",
    findings: [{ issue_key: "CVE-2023-45857", label: "CVE-2023-45857 · axios", severity: "high", node_ids: ["vuln:CVE-2023-45857"] }],
  } as never);
}

it("opens on the asset's findings when its finding count was clicked", async () => {
  const load = scopePage();
  render(<GraphEntityDrawer data={{ ...axios, inspectFindings: true }} scanId="scan-one" onClose={() => {}} enrich={false} />);
  expect(screen.getByRole("tab", { name: "Findings · 24" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText("CVE-2023-45857 · axios")).toBeInTheDocument();
  expect(load).toHaveBeenCalledWith("scan-one", "pkg:axios", 0, undefined, undefined, undefined);
});

it("keeps the findings one tab away when the asset itself was clicked", async () => {
  scopePage();
  render(<GraphEntityDrawer data={axios} scanId="scan-one" onClose={() => {}} enrich={false} />);
  expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  fireEvent.click(screen.getByRole("tab", { name: "Findings · 24" }));
  expect(await screen.findByText("CVE-2023-45857 · axios")).toBeInTheDocument();
});

it("has no findings tab for an asset without open findings", () => {
  render(<GraphEntityDrawer data={{ ...axios, findingAggregate: { ...aggregate, issue_count: 0 } }} scanId="scan-one" onClose={() => {}} enrich={false} />);
  expect(screen.queryByRole("tab", { name: /^Findings/ })).toBeNull();
});

it("marks a finding-count click as a request for the findings", () => {
  const inspect = vi.fn();
  const [node] = withFindingDrilldowns([{ id: "pkg:axios", position: { x: 0, y: 0 }, data: axios } as Node<LineageNodeData>], vi.fn(), inspect);
  node!.data.onExploreFindings!();
  expect(inspect.mock.calls[0]![0].data).toMatchObject({ label: "axios@0.21.1", inspectFindings: true });
});
