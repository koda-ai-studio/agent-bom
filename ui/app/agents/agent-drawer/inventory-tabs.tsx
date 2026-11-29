"use client";

import { useMemo, type ReactNode } from "react";

import type { Agent } from "@/lib/api";
import { credentialRows, packageRows, toolRows, type CredentialRow, type PackageRow, type ToolRow } from "./model";
import { PagedList } from "./paged-list";

const ROW = "flex min-w-0 items-center gap-3 px-3 py-1.5 text-xs";
const SERVER = "ml-auto min-w-0 max-w-[40%] shrink truncate text-right font-mono text-ink-tertiary";

const packageText = (row: PackageRow) => `${row.name} ${row.version} ${row.ecosystem} ${row.server}`;
const toolText = (row: ToolRow) => `${row.name} ${row.description} ${row.server}`;
const credentialText = (row: CredentialRow) => `${row.name} ${row.server}`;

function TabSection({ title, count, note, children }: { title: string; count: number; note?: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="space-y-2">
      <h3 className="flex items-baseline gap-2 text-sm font-semibold text-foreground">
        {title}
        <span className="text-xs font-normal text-ink-tertiary">({count})</span>
      </h3>
      {note ? <p className="text-xs text-ink-tertiary">{note}</p> : null}
      {children}
    </section>
  );
}

export function PackagesTab({ agent }: { agent: Agent }) {
  const rows = useMemo(() => packageRows(agent), [agent]);
  return (
    <TabSection title="Packages" count={rows.length}>
      <PagedList
        items={rows}
        itemLabel="packages"
        emptyText="No packages recorded on this agent's servers."
        searchText={packageText}
        renderRow={(row) => (
          <div className={ROW}>
            <span className="min-w-0 truncate font-mono font-medium text-foreground" title={row.name}>{row.name}</span>
            <span className="shrink-0 font-mono text-ink-secondary">{row.version}</span>
            <span className="shrink-0 rounded bg-surface-muted px-1.5 py-0.5 text-[10px] text-ink-secondary">{row.ecosystem}</span>
            {row.vulnerabilities ? (
              <span className="shrink-0" style={{ color: "var(--status-warn)" }}>{row.vulnerabilities} vuln{row.vulnerabilities === 1 ? "" : "s"}</span>
            ) : null}
            <span className={SERVER} title={row.server}>{row.server}</span>
          </div>
        )}
      />
    </TabSection>
  );
}

export function ToolsTab({ agent }: { agent: Agent }) {
  const rows = useMemo(() => toolRows(agent), [agent]);
  return (
    <TabSection title="Tools" count={rows.length}>
      <PagedList
        items={rows}
        itemLabel="tools"
        emptyText="No tools recorded on this agent's servers."
        searchText={toolText}
        renderRow={(row) => (
          <div className={ROW}>
            <span className="shrink-0 font-mono font-medium text-foreground">{row.name}</span>
            {row.description ? <span className="min-w-0 truncate text-ink-secondary" title={row.description}>{row.description}</span> : null}
            <span className={SERVER} title={row.server}>{row.server}</span>
          </div>
        )}
      />
    </TabSection>
  );
}

export function CredentialsTab({ agent }: { agent: Agent }) {
  const rows = useMemo(() => credentialRows(agent), [agent]);
  return (
    <TabSection title="Credentials" count={rows.length} note="Credential-backed environment variable names per server. Values are never collected or shown.">
      <PagedList
        items={rows}
        itemLabel="credentials"
        emptyText="No credential-backed environment variables on this agent's servers."
        searchText={credentialText}
        renderRow={(row) => (
          <div className={ROW}>
            <span className="min-w-0 truncate font-mono font-medium" style={{ color: "var(--status-warn)" }}>{row.name}</span>
            <span className={SERVER} title={row.server}>{row.server}</span>
          </div>
        )}
      />
    </TabSection>
  );
}
