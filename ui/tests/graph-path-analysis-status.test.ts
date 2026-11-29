import { describe, expect, it } from "vitest";

import { graphAnalysisStatusCopy, pathAnalysisStatus } from "@/components/graph-analysis-status";
import type { GraphAnalysisStatus } from "@/lib/graph-schema";

const status = (state: GraphAnalysisStatus["status"], reason_codes: string[] = []): GraphAnalysisStatus => ({ status: state, reason_codes, limits: {}, observed: {} });

describe("the path queue's analysis status covers every path analysis", () => {
  it("is limited when identity reach dropped targets even though fusion completed", () => {
    const combined = pathAnalysisStatus({
      attack_path_fusion: status("complete"),
      agent_identity_reach_paths: status("limited", ["target_cap_reached"]),
      asset_canonicalization: status("limited", ["conflicting_attributes"]),
    });
    expect(combined?.status).toBe("limited");
    const copy = graphAnalysisStatusCopy(combined);
    expect(copy.label).toBe("Attack-path analysis limited");
    expect(copy.detail).toContain("agent identity reach: an identity reached more targets than the per-identity cap");
    expect(copy.detail).not.toContain("conflicting");
  });

  it("names every limited path analysis and keeps fusion reasons unprefixed", () => {
    const combined = pathAnalysisStatus({
      attack_path_fusion: status("limited", ["path_cap_reached"]),
      workload_pivot_paths: status("limited", ["path_cap_reached"]),
    });
    expect(graphAnalysisStatusCopy(combined).detail).toBe("Results are partial: additional candidate paths were omitted; workload pivots: additional candidate paths were omitted.");
  });

  it("reports complete only when every path analysis completed, and failed over limited", () => {
    expect(pathAnalysisStatus({ attack_path_fusion: status("complete"), paths: status("complete") })?.status).toBe("complete");
    expect(pathAnalysisStatus({ paths: status("limited", ["visit_cap_reached"]), component_paths: status("failed", ["analysis_error"]) })?.status).toBe("failed");
    expect(pathAnalysisStatus({ asset_canonicalization: status("limited") })).toBeUndefined();
  });
});
