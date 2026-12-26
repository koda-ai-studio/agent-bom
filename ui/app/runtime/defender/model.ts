import type { components } from "@/lib/api-schema.generated";

type Schema = components["schemas"];
export type WindowData = Schema["DefenderWindow"];
export type EventRow = WindowData["events"][number];
export type Agent = Schema["FleetAgentDetailResponse"];
export type Proof = Schema["DefenderRetest"];
export type Plan = Schema["DefenderPlan"];
export const root = "/v1/gateway/defender";
export const development = (row: EventRow) => row.development_mode || row.event_type.endsWith(".dev_bypass");

export function signal(row: EventRow) {
  if (row.event_type.endsWith("result_blocked")) return "Result blocked";
  if (row.decision === "deny") return "Denied";
  if (development(row)) return "Development";
  if (row.event_type.endsWith("redacted")) return "Redacted";
  if (row.event_type.endsWith(".warned")) return "Warning";
  if (row.event_type.endsWith(".observed")) return "Observed";
  return row.decision === "allow" ? "Allowed" : "Unknown";
}

export function sessions(rows: EventRow[]) {
  const groups = new Map<string, EventRow[]>();
  for (const row of rows) {
    const key = JSON.stringify([row.tenant_id, row.source_id, row.session_id, row.agent_id, row.identity_id,
      development(row), row.session_id && row.agent_id && row.source_id ? null : row.ingest_ordinal]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(row);
  }
  return Array.from(groups, ([key, events]) => {
    const denied = events.filter(e => e.decision === "deny").length;
    const attention = events.filter(e => signal(e) !== "Allowed" && signal(e) !== "Observed");
    const first = attention.find(e => e.decision === "deny") ?? attention[0] ?? events[0]!;
    return { key, events, first, denied, flagged: attention.length };
  }).sort((a,b) => b.denied - a.denied || b.flagged - a.flagged);
}

export function when(value: string) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(5,19).replace("T"," ") + " UTC" : "Time unknown";
}
