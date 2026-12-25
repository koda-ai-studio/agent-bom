import type { UnifiedEdge } from "./graph-schema";

type Receipt = Record<string, unknown>;
function isReceipt(value: unknown): value is Receipt {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
export function activityRecords(edge: UnifiedEdge): Receipt[] {
  const proof = edge.evidence;
  if (!proof) return [];
  if (Array.isArray(proof.runtime_receipts) && proof.runtime_receipts.length) {
    return proof.runtime_receipts.filter(isReceipt);
  }
  return proof.runtime_observed === true || proof.runtime_observed_state === "observed"
    || proof.tier === "runtime_observed" || proof.event_id || proof.trace_id ? [proof] : [];
}

function negative(r: Receipt) {
  const count = r.observation_count ?? r.count;
  const failures = r.failure_count ?? r.error_count;
  const rejected = ["failed", "failure", "error", "blocked", "denied", "deny", "explicit_deny", "implicit_deny"];
  return r.blocked === true || [r.runtime_observed_state, r.runtime_outcome, r.outcome, r.decision]
    .some(value => rejected.includes(String(value).trim().toLowerCase()))
    || (typeof failures === "number" && failures > 0 && (r.success_count === 0 || (r.success_count == null && count == null)))
    || (typeof count === "number" && count > 0 && count === failures);
}

// A runtime attempt can contradict a projected link. Never promote one into a grant.
export function contradictsAccess(proof: Receipt) {
  const rows = proof.runtime_receipts;
  return negative(proof) || (rows != null && (!Array.isArray(rows) || rows.some(r => !isReceipt(r) || negative(r))));
}

export function evidenceLabel(tier: unknown) {
  switch (tier) {
    case "runtime_observed": return "Runtime";
    case "static_scan": return "Static scan";
    case "modeled_infrastructure": return "Modeled";
    case "recorded": return "Recorded";
    case "derived": return "Derived";
    default: return "Unclassified";
  }
}
