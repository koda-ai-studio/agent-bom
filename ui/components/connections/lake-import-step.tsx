import type { ReactNode } from "react";
import { CopyTextButton } from "@/components/connections/wizard-controls";

export function LakeCommand({ title, text }: { title: string; text: string }) {
  return <div className="min-w-0 rounded-lg border border-outline bg-surface-elevated px-3 py-2">
    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
      <span className="text-[11px] font-medium text-ink-secondary">{title}</span>
      <CopyTextButton text={text} label={`Copy ${title.toLowerCase()}`} />
    </div>
    <pre className="max-w-full overflow-x-auto whitespace-pre-wrap text-xs leading-5 [overflow-wrap:anywhere]"><code>{text}</code></pre>
  </div>;
}

export function LakeDetails({ summary = "Details", children }: { summary?: string; children: ReactNode }) {
  return <details className="group text-xs leading-5 text-ink-secondary">
    <summary className="cursor-pointer select-none font-medium text-ink-tertiary hover:text-foreground">{summary}</summary>
    <div className="mt-1.5 space-y-1.5">{children}</div>
  </details>;
}

type StepProps = { index: number; title: string; lead: string; action: ReactNode; details: ReactNode };

export function LakeStep({ index, title, lead, action, details }: StepProps) {
  return <li className="flex min-w-0 flex-col gap-2 rounded-xl border border-[color:var(--border-subtle)] bg-[color:var(--surface)] p-3">
    <div className="flex min-w-0 items-center gap-2">
      <span aria-hidden="true" className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-[11px] font-semibold text-[color:var(--accent)]">{index}</span>
      <h3 className="truncate text-sm font-semibold">{title}</h3>
    </div>
    <p className="text-xs leading-5 text-ink-secondary">{lead}</p>
    {action}
    <LakeDetails>{details}</LakeDetails>
  </li>;
}
