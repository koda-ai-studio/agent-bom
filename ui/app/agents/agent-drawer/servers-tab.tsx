"use client";

import { ChevronRight, Key, Link2, Package, TerminalSquare, Wrench } from "lucide-react";
import { useCallback, useMemo, useState } from "react";

import type { Agent, MCPServer } from "@/lib/api";
import { DiscoveryProvenanceTags, safeCommandLine, safeDisplayUrl } from "../agent-display";
import { serverCredentialNames } from "./model";
import { PagedList } from "./paged-list";

const TOOL_CHIPS_SHOWN = 24;

type ServerItem = { key: string; srv: MCPServer };

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;
const WARN_CHIP = { borderColor: "var(--status-warn-border)", backgroundColor: "var(--status-warn-bg)", color: "var(--status-warn)" };
const DANGER_CHIP = { borderColor: "var(--status-danger-border)", backgroundColor: "var(--status-danger-bg)", color: "var(--status-danger)" };

export function ServersTab({ agent, onShowTools }: { agent: Agent; onShowTools: () => void }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const items = useMemo<ServerItem[]>(() => agent.mcp_servers.map((srv, index) => ({ key: `${srv.name}-${index}`, srv })), [agent]);
  const searchText = useCallback((item: ServerItem) => `${item.srv.name} ${item.srv.transport ?? ""}`, []);
  return (
    <section aria-label="Servers and manifests" className="space-y-2">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
        Servers and manifests
        <span className="text-xs font-normal text-ink-tertiary">({agent.mcp_servers.length})</span>
      </h3>
      <PagedList
        items={items}
        itemLabel="servers"
        emptyText="No servers or manifests recorded for this agent."
        searchText={searchText}
        renderRow={(item) => (
          <ServerRow
            srv={item.srv}
            expanded={expanded === item.key}
            onToggle={() => setExpanded(expanded === item.key ? null : item.key)}
            onShowTools={onShowTools}
          />
        )}
      />
    </section>
  );
}

function ServerRow({ srv, expanded, onToggle, onShowTools }: { srv: MCPServer; expanded: boolean; onToggle: () => void; onShowTools: () => void }) {
  const creds = serverCredentialNames(srv);
  const tools = srv.tools?.length ?? 0;
  return (
    <div data-testid="agent-server-row">
      <button
        type="button"
        aria-expanded={expanded}
        onClick={onToggle}
        className="flex w-full min-w-0 items-center gap-2 px-3 py-2 text-left text-xs hover:bg-surface-muted"
      >
        <ChevronRight className={`h-3.5 w-3.5 shrink-0 text-ink-tertiary transition-transform ${expanded ? "rotate-90" : ""}`} aria-hidden="true" />
        <span className="min-w-0 truncate font-mono font-semibold text-foreground" title={srv.name}>{srv.name}</span>
        {srv.security_blocked ? <span className="shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px]" style={DANGER_CHIP}>blocked</span> : null}
        {creds.length ? <span className="shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px]" style={WARN_CHIP}>creds</span> : null}
        <span className="ml-auto flex shrink-0 items-center gap-2.5 text-ink-tertiary">
          {srv.transport ? <span className="hidden font-mono sm:inline">{srv.transport}</span> : null}
          <span className="flex items-center gap-0.5" title={plural(srv.packages.length, "package")}><Package className="h-3 w-3" aria-hidden="true" />{srv.packages.length}</span>
          <span className="flex items-center gap-0.5" title={plural(tools, "tool")}><Wrench className="h-3 w-3" aria-hidden="true" />{tools}</span>
          <span className="flex items-center gap-0.5" title={plural(creds.length, "credential")} style={creds.length ? { color: "var(--status-warn)" } : undefined}>
            <Key className="h-3 w-3" aria-hidden="true" />{creds.length}
          </span>
        </span>
      </button>
      {expanded ? <ServerManifest srv={srv} creds={creds} onShowTools={onShowTools} /> : null}
    </div>
  );
}

function ServerManifest({ srv, creds, onShowTools }: { srv: MCPServer; creds: string[]; onShowTools: () => void }) {
  return (
    <div className="space-y-2.5 border-t border-outline bg-surface-muted px-3 py-2.5 text-xs">
      {srv.transport ? <p className="font-mono text-ink-tertiary sm:hidden">transport: {srv.transport}</p> : null}
      <DiscoveryProvenanceTags provenance={srv.discovery_provenance} />
      {srv.command ? (
        <p className="flex items-start gap-1.5 font-mono text-ink-tertiary">
          <TerminalSquare className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="break-all">{safeCommandLine(srv.command, srv.args)}</span>
        </p>
      ) : null}
      {srv.url ? (
        <p className="flex items-start gap-1.5 font-mono text-ink-tertiary">
          <Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="break-all">{safeDisplayUrl(srv.url)}</span>
        </p>
      ) : null}
      <p className="text-ink-tertiary">
        {plural(srv.packages.length, "package")} · {plural(srv.tools?.length ?? 0, "tool")} · {plural(creds.length, "credential")}
      </p>
      {creds.length ? <CredentialChips names={creds} /> : null}
      {srv.tools?.length ? <ToolChips names={srv.tools.map((tool) => tool.name)} onShowTools={onShowTools} /> : null}
    </div>
  );
}

function CredentialChips({ names }: { names: string[] }) {
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-[0.18em]" style={{ color: "var(--status-warn)" }}>Credential-backed env vars</p>
      <div className="flex flex-wrap gap-1.5">
        {names.map((name) => <span key={name} className="rounded border px-2 py-0.5 font-mono text-[11px]" style={WARN_CHIP}>{name}</span>)}
      </div>
    </div>
  );
}

function ToolChips({ names, onShowTools }: { names: string[]; onShowTools: () => void }) {
  const hidden = names.length - TOOL_CHIPS_SHOWN;
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-[0.18em] text-ink-tertiary">Tools</p>
      <div className="flex flex-wrap gap-1.5">
        {names.slice(0, TOOL_CHIPS_SHOWN).map((name, index) => <span key={`${name}-${index}`} className="agents-chip">{name}</span>)}
        {hidden > 0 ? (
          <button type="button" onClick={onShowTools} className="text-[11px] font-medium text-accent-mint hover:underline">
            +{hidden} more in Tools
          </button>
        ) : null}
      </div>
    </div>
  );
}
