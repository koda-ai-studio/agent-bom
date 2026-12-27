import { describe, expect, it } from "vitest";
import { sessions, signal, type EventRow } from "@/app/runtime/defender/model";

const base = {tenant_id:"west", agent_id:"bot", source_id:"proxy", session_id:"s1", identity_id:"actor",
  event_type:"gateway.tool_call.allowed",decision:"allow", ingest_ordinal:1, development_mode:false} as EventRow;

describe("Defender", () => {
  it("separates reused session IDs and development from real decisions", () => {
    const variants = [{tenant_id:"east"},{agent_id:"bot2"},{identity_id:"actor2"},{source_id:"b"},{development_mode:true},
      {session_id:""},{session_id:""}];
    const items = variants.map((v,i) => ({...base,...v,ingest_ordinal:i+2}));
    const denied = {...base,ingest_ordinal:9, decision:"deny",event_type:"gateway.tool_call.blocked"};
    const groups = sessions([base,...items,denied]);
    expect(groups).toHaveLength(8);
    expect(groups[0]?.first).toBe(denied);
    expect(groups[0]?.events).toEqual([base,denied]);
  });

  it("does not claim a blocked result prevented the tool call", () => {
    expect(signal({...base,event_type:"gateway.dlp.result_blocked",decision:"deny"})).toBe("Result blocked");
    expect(signal({...base,event_type:"gateway.dlp.arguments_redacted"})).toBe("Redacted");
    expect(signal({...base,event_type:"gateway.runtime_profile.dev_bypass"})).toBe("Development");
  });
});
