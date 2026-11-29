"use client";

import { Key, Shield } from "lucide-react";

import { StatStrip } from "@/components/stat-strip";
import type { Agent } from "@/lib/api";
import { AgentBlastSummary } from "../agent-blast-summary";
import { DiscoveryEnvelopeCard, DiscoveryProvenanceTags } from "../agent-display";
import type { AgentDrawerTab } from "./model";

export type AgentDrawerCounts = { mcpServers: number; packages: number; tools: number; credentials: number };

export function OverviewTab({
  agent,
  counts,
  fullDetailHref,
  onSelect,
}: {
  agent: Agent;
  counts: AgentDrawerCounts;
  fullDetailHref: string;
  onSelect: (tab: AgentDrawerTab) => void;
}) {
  return (
    <div className="space-y-4">
      <StatStrip
        items={[
          { label: "MCP servers", value: counts.mcpServers, onClick: () => onSelect("servers"), title: "Open the Servers tab" },
          { label: "Packages", value: counts.packages, onClick: () => onSelect("packages"), title: "Open the Packages tab" },
          { label: "Tools", value: counts.tools, onClick: () => onSelect("tools"), title: "Open the Tools tab" },
          { label: "Credentials", value: counts.credentials, accent: "warn", onClick: () => onSelect("credentials"), title: "Open the Credentials tab" },
        ]}
      />
      <section aria-label="Blast radius" className="agents-elevated-card">
        <div className="agents-section-label mb-2">
          <Key className="h-3.5 w-3.5" />
          Blast radius
        </div>
        <AgentBlastSummary agentName={agent.name} moreHref={fullDetailHref} />
      </section>
    </div>
  );
}

export function ProvenanceTab({ agent }: { agent: Agent }) {
  return (
    <div className="space-y-4">
      {agent.discovery_provenance ? (
        <section aria-label="Asset discovery provenance" className="agents-elevated-card">
          <div className="agents-section-label mb-2">
            <Shield className="h-3.5 w-3.5" />
            Asset discovery provenance
          </div>
          <DiscoveryProvenanceTags provenance={agent.discovery_provenance} />
        </section>
      ) : null}
      {agent.discovery_envelope ? <DiscoveryEnvelopeCard envelope={agent.discovery_envelope} /> : null}
    </div>
  );
}
