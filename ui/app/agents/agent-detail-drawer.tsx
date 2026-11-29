"use client";

import { ArrowRight, GitBranch } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { DetailTabs, type DetailTab } from "@/components/detail-tabs";
import { Drawer } from "@/components/drawer";
import { Agent } from "@/lib/api";
import { agentRecordDisplayName, entityIdHint } from "@/lib/display-name";
import { agentCredentialCount, agentPackageCount, ConfiguredPill, isMcpServer } from "./agent-display";
import { CredentialsTab, PackagesTab, ToolsTab } from "./agent-drawer/inventory-tabs";
import { hasProvenance, type AgentDrawerTab } from "./agent-drawer/model";
import { OverviewTab, ProvenanceTab, type AgentDrawerCounts } from "./agent-drawer/overview-tab";
import { ServersTab } from "./agent-drawer/servers-tab";

function drawerCounts(agent: Agent): AgentDrawerCounts {
  return {
    mcpServers: agent.mcp_servers.filter(isMcpServer).length,
    packages: agentPackageCount(agent),
    tools: agent.mcp_servers.reduce((sum, srv) => sum + (srv.tools?.length ?? 0), 0),
    credentials: agentCredentialCount(agent),
  };
}

function drawerTabs(agent: Agent, counts: AgentDrawerCounts): DetailTab<AgentDrawerTab>[] {
  const tabs: DetailTab<AgentDrawerTab>[] = [
    { key: "overview", label: "Overview" },
    { key: "servers", label: "Servers", badge: agent.mcp_servers.length.toLocaleString("en-US") },
    { key: "packages", label: "Packages", badge: counts.packages.toLocaleString("en-US") },
    { key: "tools", label: "Tools", badge: counts.tools.toLocaleString("en-US") },
    { key: "credentials", label: "Credentials", badge: counts.credentials.toLocaleString("en-US") },
  ];
  if (hasProvenance(agent)) tabs.push({ key: "provenance", label: "Provenance" });
  return tabs;
}

function agentDetailHref(agent: Agent): string {
  return `/agents?name=${encodeURIComponent(agent.canonical_id || agent.stable_id || agent.name)}`;
}

export function AgentDetailDrawer({ agent, open, onClose }: { agent: Agent | null; open: boolean; onClose: () => void }) {
  if (!agent) return null;
  return <AgentDrawerPanel key={agent.canonical_id || agent.stable_id || agent.name} agent={agent} open={open} onClose={onClose} />;
}

function AgentDrawerPanel({ agent, open, onClose }: { agent: Agent; open: boolean; onClose: () => void }) {
  const [tab, setTab] = useState<AgentDrawerTab>("overview");
  const counts = drawerCounts(agent);
  const displayName = agentRecordDisplayName(agent);
  const detailHref = agentDetailHref(agent);
  const tabs = drawerTabs(agent, counts);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      eyebrow={agent.agent_type}
      title={displayName}
      subtitle={[entityIdHint(agent.name, displayName), agent.source ?? agent.config_path].filter(Boolean).join(" · ")}
      headerAside={<ConfiguredPill />}
      size="2xl"
      ariaLabel={`Agent ${displayName}`}
      navigation={<DetailTabs tabs={tabs} value={tab} onChange={setTab} ariaLabel="Agent detail sections" scroll />}
      footer={
        <div className="flex flex-wrap gap-2">
          <Link href={detailHref} className="agents-primary-action">
            <ArrowRight className="h-3.5 w-3.5" />
            Full detail
          </Link>
          <Link href={`${detailHref}&view=lifecycle`} className="agents-toolbar-action">
            <GitBranch className="h-3.5 w-3.5" />
            Lifecycle graph
          </Link>
        </div>
      }
    >
      <div role="tabpanel" aria-label={tabs.find((entry) => entry.key === tab)?.label ?? "Overview"} data-testid={`agent-detail-${agent.name}`}>
        <DrawerTabBody agent={agent} tab={tab} counts={counts} detailHref={detailHref} onSelect={setTab} />
      </div>
    </Drawer>
  );
}

function DrawerTabBody({
  agent,
  tab,
  counts,
  detailHref,
  onSelect,
}: {
  agent: Agent;
  tab: AgentDrawerTab;
  counts: AgentDrawerCounts;
  detailHref: string;
  onSelect: (tab: AgentDrawerTab) => void;
}) {
  switch (tab) {
    case "servers":
      return <ServersTab agent={agent} onShowTools={() => onSelect("tools")} />;
    case "packages":
      return <PackagesTab agent={agent} />;
    case "tools":
      return <ToolsTab agent={agent} />;
    case "credentials":
      return <CredentialsTab agent={agent} />;
    case "provenance":
      return <ProvenanceTab agent={agent} />;
    default:
      return <OverviewTab agent={agent} counts={counts} fullDetailHref={detailHref} onSelect={onSelect} />;
  }
}
