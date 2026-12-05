"use client";

import { Loader2 } from "lucide-react";

const BUTTON = "rounded-md border border-outline px-2.5 py-1 text-xs font-medium text-ink-secondary transition hover:border-outline-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50";

/** Sticky bar for the rows selected on this page. Every action works on loaded rows only. */
export function FindingsBulkBar({ count, requestable, canRequestException, busy, onExportCsv, onExportJson, onRequestException, onClear }: {
  count: number;
  requestable: number;
  canRequestException: boolean;
  busy: boolean;
  onExportCsv: () => void;
  onExportJson: () => void;
  onRequestException: () => void;
  onClear: () => void;
}) {
  const requestTitle = !canRequestException ? "Contributor role required to request exceptions"
    : requestable === 0 ? "Every selected finding already has an exception awaiting approval"
      : "Request a false-positive exception for each selected finding; an admin approves each one";
  return (
    <div role="region" aria-label="Bulk actions"
      className="sticky top-0 z-20 flex flex-wrap items-center gap-2 border-b border-outline bg-surface-elevated px-3 py-2">
      <span className="text-xs font-medium text-foreground" aria-live="polite">{count} selected</span>
      <span aria-hidden="true" className="h-4 w-px bg-[color:var(--border-subtle)]" />
      <button type="button" onClick={onExportCsv} className={BUTTON}>Export CSV</button>
      <button type="button" onClick={onExportJson} className={BUTTON}>Export JSON</button>
      <button type="button" onClick={onRequestException} disabled={busy || !canRequestException || requestable === 0} title={requestTitle} className={`${BUTTON} inline-flex items-center gap-1`}>
        {busy ? <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" /> : null}
        Request exception ({requestable})
      </button>
      <button type="button" onClick={onClear} className="ml-auto rounded-md px-2 py-1 text-xs text-ink-tertiary transition hover:text-foreground">Clear selection</button>
    </div>
  );
}
