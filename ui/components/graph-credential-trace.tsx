"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowLeft, Bot, KeyRound, Server, type LucideIcon } from "lucide-react";
import type { CredentialTrace } from "@/lib/graph-credential-trace";
import { SeverityBadge } from "@/components/severity-badge";

function Step({ icon: Icon, title, name }: { icon: LucideIcon; title: string; name: string }) {
  return <div className="min-w-0 rounded-xl border border-outline bg-surface-elevated p-3 md:p-4">
    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-ink-secondary">
      <Icon size={17} aria-hidden />{title}
    </div>
    <p className="mt-2 font-semibold text-foreground [overflow-wrap:anywhere] md:text-base">{name}</p>
  </div>;
}

function LinkVerb({ verb }: { verb: string }) {
  return <div className="relative grid h-11 place-items-center text-xs font-semibold text-emerald-700 dark:text-emerald-300 @3xl:h-auto">
    <span aria-hidden className="absolute inset-y-0 left-6 w-px bg-current @3xl:inset-x-0 @3xl:top-1/2 @3xl:h-px @3xl:w-auto" />
    <span aria-hidden className="absolute bottom-0 left-[20px] border-x-[5px] border-t-[7px] border-x-transparent @3xl:bottom-auto @3xl:left-auto @3xl:right-0 @3xl:top-[calc(50%-4px)] @3xl:border-y-[5px] @3xl:border-l-[7px] @3xl:border-r-0 @3xl:border-y-transparent @3xl:border-l-current" />
    <span className="absolute left-10 @3xl:bottom-[calc(50%+6px)] @3xl:left-auto">{verb}</span>
  </div>;
}

export function GraphCredentialTrace({ trace, scope, partial, initialId, onClose }: {
  initialId?: string; trace: CredentialTrace; scope: string | null; partial: boolean; onClose: () => void;
}) {
  const { paths, total, agent, finding, findingId, scan } = trace;
  const panel = useRef<HTMLElement>(null);
  useEffect(() => { panel.current?.scrollIntoView?.({ block: "start" }); }, []);
  const [selected, setSelected] = useState(initialId ?? paths[0]!.id);
  const path = paths.find(p => p.id === selected) ?? paths[0]!;
  const keyCounts = new Map<string, number>();
  for (const p of paths) keyCounts.set(p.key, (keyCounts.get(p.key) ?? 0) + 1);
  const labels = paths.map(p => keyCounts.get(p.key)! > 1 ? p.key + " · " + p.server.label : p.key);
  const duplicateLabels = new Set(labels).size !== labels.length;
  const servers = new Set(paths.map(p => p.server.id)).size;
  const href = "/findings?" + new URLSearchParams({ scan, finding: findingId });
  return <section ref={panel} aria-label="Credential investigation" className="@container scroll-mt-16 md:scroll-mt-60 min-w-0 space-y-3 bg-surface p-4 text-sm text-foreground [overflow-wrap:anywhere]">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <button type="button" autoFocus onClick={onClose} className="graph-page-action flex items-center gap-2">
        <ArrowLeft size={16} aria-hidden />{initialId ? "Back to ranked path" : "Back to connections"}
      </button>
      {scope && <span className="text-xs text-ink-secondary">{scope}</span>}
    </div>
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-lg font-semibold">{finding.label}</h3>
        <SeverityBadge severity={finding.severity || "unknown"} />
      </div>
      <p className="mt-1 text-ink-secondary">{paths.length} of {total} credential {total === 1 ? "reference" : "references"} traced across {servers} {servers === 1 ? "server" : "servers"}.
        {partial && <span> Partial neighborhood.</span>}</p>
      {agent.attributes?.source === "bundled-first-run-sample" &&
        <p className="mt-1 text-xs text-ink-secondary">Sample workspace · Offline quickstart skips package vulnerability checks.</p>}
    </div>
    <div className="space-y-4 rounded-xl border border-outline p-3 @3xl:p-4">
      {paths.length > 1 && (paths.length <= 3 ?
        <div role="group" aria-label="Credential reference" className="flex flex-wrap gap-2">
          {paths.map((p, i) => <button key={p.id} type="button" aria-pressed={path.id === p.id}
            className="min-w-0 rounded-lg border border-outline px-3 py-2 text-left text-sm font-medium text-ink-secondary hover:text-foreground aria-pressed:border-foreground aria-pressed:bg-surface-elevated aria-pressed:text-foreground"
            onClick={() => setSelected(p.id)}>
            {duplicateLabels && (i + 1) + ". "}{labels[i]}
          </button>)}
        </div> :
        <label className="flex flex-wrap items-center gap-2 text-sm font-medium">Credential reference
          <select className="min-w-0 max-w-full rounded-md border border-outline bg-surface px-2 py-2 text-sm text-foreground"
            value={path.id} onChange={e => setSelected(e.target.value)}>
            {paths.map((p, i) => <option key={p.id} value={p.id}>{i + 1}. {labels[i]}</option>)}
          </select>
        </label>)}
      {initialId && path.id !== initialId && <p role="status" className="text-sm text-ink-secondary">Another reference on this finding. <button type="button"
        className="font-medium text-foreground underline" onClick={() => setSelected(initialId)}>Show ranked reference</button></p>}
      <div aria-live="polite" className="grid grid-cols-1 @3xl:grid-cols-[1fr_12%_1fr_12%_1.2fr]">
        <Step icon={Bot} title="Agent" name={agent.label} />
        <LinkVerb verb="Uses" />
        <Step icon={Server} title="MCP server" name={path.server.label} />
        <LinkVerb verb="References" />
        <Step icon={KeyRound} title="Environment key" name={path.key} />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-1 border-t border-outline pt-3 text-xs">
        <span>Source · Static configuration</span>
        <strong className="text-amber-800 dark:text-amber-300">Runtime use unverified</strong>
      </div>
      <details className="text-sm">
        <summary className="cursor-pointer font-medium">Inspect recorded relationships</summary>
        <div className="mt-2 space-y-1 text-ink-secondary">
          <p>{agent.label} → <code>uses</code> → {path.server.label}</p>
          <p>{path.server.label} → <code>exposes_cred</code> → {path.key}</p>
          <p>Both the agent and key link to the same finding via <code>vulnerable_to</code> · AGENT_REACHES_PRIVILEGED</p>
          {duplicateLabels && <p>Server ID · {path.server.id}</p>}
          <p>Scan · {scan}</p><p>Finding · {findingId}</p>
        </div>
      </details>
    </div>
    <div className="grid gap-3 @3xl:grid-cols-2">
      <div className="space-y-2 rounded-xl border border-outline p-4 text-ink-secondary">
        <h4 className="font-semibold text-foreground">Why this matters</h4>
        <p>{agent.label} uses {path.server.label}, which references {path.key}. The scan cannot establish whether the key was valid, read or used.</p>
        {!!path.tools.length && <p>Configured tools · {path.tools.join(", ")}</p>}
        {!!path.issues.length && <p>Server findings · {path.issues.join(", ")}</p>}
      </div>
      <div className="space-y-2 rounded-xl border border-outline p-4 text-ink-secondary">
        <h4 className="font-semibold text-foreground">Reduce the exposure</h4>
        <p>Remove {path.key} from {path.server.label} if unused. For required access, use a short-lived token with only the permissions this server needs.</p>
        <p>Rescan the same project and verify the binding changed. Check runtime access separately.</p>
        <a className="inline-block font-medium text-foreground underline underline-offset-4" href={href}>Open finding</a>
      </div>
    </div>
  </section>;
}
