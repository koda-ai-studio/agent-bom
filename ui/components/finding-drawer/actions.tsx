"use client";

import Link from "next/link";
import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { Check, ExternalLink, Link2, MoreVertical, Wrench } from "lucide-react";

import type { FindingTriageDecision, FindingTriageItem, FindingTriageJustification } from "@/lib/api";
import { buildFindingInvestigationHref } from "@/lib/finding-investigation-href";
import type { EnrichedVuln } from "@/lib/findings-view";
import { remediationHref } from "@/lib/page-links";
import { ActionButton } from "@/components/finding-drawer/primitives";

export const TRIAGE_ROLE_HINT = "Contributor role required to update triage.";

export type TriageDecisionHandler = (
  vuln: EnrichedVuln,
  decision: FindingTriageDecision,
  justification?: FindingTriageJustification,
) => void;

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Clipboard can be denied or unavailable in an insecure context.
    return false;
  }
}

export function FindingActionRow({
  vuln,
  triage,
  triageBusy,
  canTriage,
  onTriageDecision,
  onRemediate,
  graphScanId,
}: {
  vuln: EnrichedVuln;
  triage: FindingTriageItem | undefined;
  triageBusy: boolean;
  canTriage: boolean;
  onTriageDecision: TriageDecisionHandler;
  onRemediate: () => void;
  graphScanId?: string | undefined;
}) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const hint = canTriage ? undefined : TRIAGE_ROLE_HINT;

  return (
    <div role="toolbar" aria-label="Finding actions" className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={onRemediate}
        className="inline-flex items-center gap-1.5 rounded-lg bg-accent-mint px-3 py-1.5 text-xs font-semibold text-[color:var(--accent-contrast)] transition-opacity hover:opacity-90"
      >
        <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
        Remediate
      </button>
      <ActionButton label="Investigate" busy={triageBusy} disabled={!canTriage || Boolean(triage)} title={hint} onClick={() => onTriageDecision(vuln, "under_investigation")} />
      <ActionButton label="Affected" busy={triageBusy} disabled={!canTriage} title={hint} onClick={() => onTriageDecision(vuln, "affected")} />
      <ActionButton label="Not affected" busy={triageBusy} disabled={!canTriage} title={hint} onClick={() => onTriageDecision(vuln, "not_affected", "vulnerable_code_not_in_execute_path")} />
      <Link
        href={buildFindingInvestigationHref(vuln, { scanId: graphScanId })}
        data-testid="finding-investigate-estate"
        className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium text-accent-mint hover:underline"
      >
        Open in investigation <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
      </Link>
      <div className="ml-auto flex items-center gap-1">
        <button
          type="button"
          aria-label="Copy link to this finding"
          title={copied ? "Link copied" : "Copy link to this finding"}
          onClick={async () => setCopied(await copyText(window.location.href))}
          className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-outline bg-surface text-ink-secondary transition-colors hover:border-outline-strong hover:text-foreground"
        >
          {copied ? <Check className="h-4 w-4" aria-hidden="true" /> : <Link2 className="h-4 w-4" aria-hidden="true" />}
        </button>
        <span className="sr-only" aria-live="polite">{copied ? "Link copied" : ""}</span>
        <OverflowMenu vuln={vuln} />
      </div>
    </div>
  );
}

function OverflowMenu({ vuln }: { vuln: EnrichedVuln }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const menu = useRef<HTMLDivElement | null>(null);
  const close = (restoreFocus: boolean) => {
    setOpen(false);
    if (restoreFocus) trigger.current?.focus();
  };

  useLayoutEffect(() => {
    if (open) menu.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: Event) => {
      const target = event.target as Node;
      if (!menu.current?.contains(target) && !trigger.current?.contains(target)) setOpen(false);
    };
    document.addEventListener("mousedown", onPointer);
    return () => document.removeEventListener("mousedown", onPointer);
  }, [open]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const items = [...(menu.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? [])];
    const index = items.indexOf(document.activeElement as HTMLElement);
    if (event.key === "Escape") {
      // Close the menu only; the drawer stays open.
      event.preventDefault();
      event.stopPropagation();
      close(true);
    } else if (event.key === "Tab") setOpen(false);
    else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      items[(index + (event.key === "ArrowDown" ? 1 : -1) + items.length) % items.length]?.focus();
    }
  };
  const itemClass = "block w-full rounded-md px-2.5 py-1.5 text-left text-xs text-ink-secondary hover:bg-surface hover:text-foreground focus:bg-surface focus:text-foreground focus:outline-none";

  return (
    <div className="relative">
      <button
        ref={trigger}
        type="button"
        aria-label="More actions"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-outline bg-surface text-ink-secondary transition-colors hover:border-outline-strong hover:text-foreground aria-expanded:border-outline-strong"
      >
        <MoreVertical className="h-4 w-4" aria-hidden="true" />
      </button>
      {open ? (
        <div
          ref={menu}
          role="menu"
          aria-label="More actions"
          onKeyDown={onKeyDown}
          className="absolute right-0 top-full z-10 mt-1 min-w-[13rem] rounded-lg border border-outline bg-surface-elevated p-1 shadow-lg"
        >
          <Link role="menuitem" href={remediationHref({ q: vuln.id })} className={itemClass} onClick={() => setOpen(false)}>
            Review remediation plan
          </Link>
          <Link role="menuitem" href={`/findings?cve=${encodeURIComponent(vuln.id)}`} className={itemClass} onClick={() => setOpen(false)}>
            Show only findings with this ID
          </Link>
          <button role="menuitem" type="button" className={itemClass} onClick={() => { close(true); void copyText(vuln.id); }}>
            Copy finding ID
          </button>
        </div>
      ) : null}
    </div>
  );
}
