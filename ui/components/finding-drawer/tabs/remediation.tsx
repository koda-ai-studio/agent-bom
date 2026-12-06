import Link from "next/link";

import { CodeLine, Panel } from "@/components/finding-drawer/primitives";
import { uniqueStrings, type EnrichedVuln } from "@/lib/findings-view";
import { remediationHref } from "@/lib/page-links";

export function RemediationTab({ vuln }: { vuln: EnrichedVuln }) {
  const fixCandidates = vuln.remediation_items.filter((item) => item.fixed_version || item.command || item.verify_command);
  const multiVersion = Math.max(vuln.package_version_count ?? 0, vuln.package_versions?.length ?? 0) > 1;
  const fixValue = vuln.current_version && vuln.fixed_version && !multiVersion
    ? `${vuln.current_version} → ${vuln.fixed_version}`
    : vuln.fixed_version ? `Upgrade to ${vuln.fixed_version}` : null;
  const narratives = uniqueStrings(vuln.remediation_items.map((item) => item.risk_narrative?.trim() ?? ""));
  const guidance = narratives[0] ?? null;
  const context = fixValue ? narratives : narratives.slice(1);

  return (
    <div className="space-y-3">
      <Panel title="Next action" accent>
        <p className="text-sm font-medium text-foreground">
          {fixValue ?? guidance ?? "Review the evidence and determine the appropriate fix."}
        </p>
        {fixValue || guidance ? <p className="mt-1 text-xs text-ink-secondary">Apply the fix, then rescan the affected asset to verify the result.</p> : null}
        {fixValue || guidance || fixCandidates.length ? (
          <Link href={remediationHref({ q: vuln.id })} className="mt-3 inline-flex rounded-lg bg-accent-mint px-3 py-1.5 text-xs font-semibold text-black hover:opacity-90">
            Review remediation
          </Link>
        ) : null}
      </Panel>

      {fixCandidates.length > 0 ? (
        <Panel title="Apply and verify">
          <details open={fixCandidates.length === 1}>
            <summary className="cursor-pointer text-sm font-medium text-foreground">
              {fixCandidates.length} fix command{fixCandidates.length === 1 ? "" : "s"}
            </summary>
            <div className="mt-2 space-y-3">
              {fixCandidates.map((item) => (
                <div key={`${item.package}:${item.current_version}`}>
                  <p className="text-sm font-medium text-foreground">{item.package} · {item.current_version} → {item.fixed_version ?? "fix version unavailable"}</p>
                  {item.action ? <p className="mt-1 text-xs text-ink-secondary">{item.action}</p> : null}
                  {item.command ? <CodeLine label="Apply" value={item.command} /> : null}
                  {item.verify_command ? <CodeLine label="Verify" value={item.verify_command} /> : null}
                </div>
              ))}
            </div>
          </details>
        </Panel>
      ) : null}

      {context.length > 0 ? (
        <Panel title="Remediation context">
          {context.map((text) => <p key={text} className="text-sm leading-6 text-ink-secondary">{text}</p>)}
        </Panel>
      ) : null}
    </div>
  );
}
