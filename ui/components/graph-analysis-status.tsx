import { AlertTriangle, CheckCircle2, CircleHelp, Gauge, XCircle } from "lucide-react";

import type { GraphAnalysisStatus } from "@/lib/graph-schema";
import { tonedChipClass } from "@/lib/toned-chip";

const REASON_LABELS: Readonly<Record<string, string>> = {
  node_cap_exceeded: "estate exceeded the analysis node cap",
  entry_cap_reached: "entry-point evaluation was capped",
  visit_cap_reached: "path traversal visit budget was reached",
  depth_cap_reached: "path traversal depth was capped",
  path_cap_reached: "additional candidate paths were omitted",
  target_cap_reached: "an identity reached more targets than the per-identity cap",
  analysis_error: "analysis failed before completion",
  legacy_snapshot: "this snapshot predates execution-status tracking",
};

/** Every analysis that contributes paths to the queue; the queue is only as complete as the least complete of them. */
const PATH_ANALYZERS: Readonly<Record<string, string>> = {
  attack_path_fusion: "",
  paths: "core paths",
  component_paths: "component paths",
  credential_finding_paths: "credential paths",
  workload_pivot_paths: "workload pivots",
  agent_identity_reach_paths: "agent identity reach",
};
const STATE_RANK: Readonly<Record<string, number>> = { not_recorded: 0, complete: 1, limited: 2, skipped: 3, failed: 4 };

/** The path queue's status across every path analysis: the worst state, with each reason named by its analysis. */
export function pathAnalysisStatus(statuses: Readonly<Record<string, GraphAnalysisStatus>> | undefined): GraphAnalysisStatus | undefined {
  const present = Object.keys(PATH_ANALYZERS).filter(name => statuses?.[name]).map(name => [name, statuses![name]!] as const);
  if (!present.length) return undefined;
  const worst = present.reduce((acc, [, status]) => (STATE_RANK[status.status] ?? 0) > (STATE_RANK[acc] ?? 0) ? status.status : acc, present[0]![1].status);
  const reasons = present.filter(([, status]) => status.status === worst).flatMap(([name, status]) =>
    status.reason_codes.map(code => PATH_ANALYZERS[name] ? `${name}:${code}` : code));
  return { status: worst, reason_codes: [...new Set(reasons)], limits: {}, observed: {} };
}

function reasonLabel(code: string): string {
  const [analyzer, reason] = code.includes(":") ? code.split(":", 2) as [string, string] : ["", code];
  const label = REASON_LABELS[reason] ?? reason.replaceAll("_", " ");
  return analyzer && PATH_ANALYZERS[analyzer] ? `${PATH_ANALYZERS[analyzer]}: ${label}` : label;
}

export function graphAnalysisStatusCopy(status: GraphAnalysisStatus | undefined): {
  label: string;
  detail: string;
  tone: "ok" | "warn" | "danger" | "neutral";
} {
  if (!status || status.status === "not_recorded") {
    return {
      label: "Analysis status unavailable",
      detail: "No analysis receipt is available for this evidence scope. Inspect source observations or ingest a completed analysis; missing status is not a request failure or a clean result.",
      tone: "neutral",
    };
  }
  if (status.status === "complete") {
    return {
      label: "Path analysis complete for this snapshot",
      detail: "Path analysis finished over the collected data only. Each path still carries its own hop-receipt verdict, so a complete analysis does not make every path's reachability verified. Assets, permissions or activity this snapshot did not collect are not covered, so this is not a statement that the environment is secure.",
      tone: "ok",
    };
  }
  const reasons = status.reason_codes.map(reasonLabel).join("; ");
  if (status.status === "limited") {
    return {
      label: "Attack-path analysis limited",
      detail: `Results are partial: ${reasons || "an execution limit was reached"}.`,
      tone: "warn",
    };
  }
  if (status.status === "skipped") {
    return {
      label: "Attack-path analysis skipped",
      detail: `No complete result is available: ${reasons || "analysis did not run"}.`,
      tone: "danger",
    };
  }
  return {
    label: "Attack-path analysis failed",
    detail: `The snapshot was preserved, but attack-path analysis did not complete: ${reasons || "analysis error"}.`,
    tone: "danger",
  };
}

export function GraphAnalysisStatusBanner({
  status,
  compact = false,
}: {
  status?: GraphAnalysisStatus | undefined;
  compact?: boolean;
}) {
  const copy = graphAnalysisStatusCopy(status);
  const Icon =
    status?.status === "complete"
      ? CheckCircle2
      : status?.status === "limited"
        ? Gauge
        : status?.status === "failed"
          ? XCircle
          : status?.status === "skipped"
            ? AlertTriangle
            : CircleHelp;

  if (compact) {
    return (
      <span
        data-testid="graph-analysis-status"
        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs ${tonedChipClass(copy.tone)}`}
        title={copy.detail}
      >
        <Icon className="h-3.5 w-3.5" aria-hidden="true" />
        {copy.label}
      </span>
    );
  }

  return (
    <div
      data-testid="graph-analysis-status"
      className={`flex items-start gap-3 rounded-2xl border p-3 ${tonedChipClass(copy.tone)}`}
      role={copy.tone === "danger" ? "alert" : "status"}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div>
        <p className="text-xs font-semibold">{copy.label}</p>
        <p className="mt-1 text-xs opacity-90">{copy.detail}</p>
      </div>
    </div>
  );
}

/** Above a populated path queue: a capped, skipped or failed analysis must not read as the complete list. */
export function PathQueueAnalysisNotice({ status }: { status?: GraphAnalysisStatus | undefined }) {
  if (!status || status.status === "complete" || status.status === "not_recorded") return null;
  return <details data-testid="path-queue-analysis-notice" className="w-fit text-xs">
    <summary className="cursor-pointer"><GraphAnalysisStatusBanner status={status} compact /></summary>
    <div className="mt-2"><GraphAnalysisStatusBanner status={status} /></div>
  </details>;
}
