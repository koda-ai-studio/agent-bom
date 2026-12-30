import type { ReactNode } from "react";

/**
 * One compact row above the investigation content: title and focus, the
 * lifecycle steps, and a collapsed menu for secondary controls. Content —
 * the ranked paths — stays the hero instead of sitting under stacked bands.
 */
export function InvestigationPageHeader({ focus, snapshot, context, steps, menu, pinned = null }: {
  focus: string | null;
  snapshot: string;
  /** Display name of the node pinned in the path graph. */
  pinned?: string | null;
  context?: ReactNode;
  steps?: ReactNode;
  menu?: ReactNode;
}) {
  return (
    <header className="space-y-2">
      <div className="investigation-heading">
        <h1>Investigation</h1>
        {menu}
        {steps ? <details name="investigation-tools" className="relative">
          <summary className="graph-explore-trigger">Review steps</summary>
          <div className="graph-explore-panel">
            <p className="mb-2 text-sm text-ink-secondary">{snapshot}</p>
            {steps}
          </div>
        </details> : <p className="min-w-0 truncate text-sm text-ink-secondary">{snapshot}</p>}
      </div>
      {focus ? <p className="break-words text-sm text-ink-secondary">{focus}</p> : null}
      {pinned ? <span className="text-xs text-ink-tertiary">Pinned {pinned}</span> : null}
      {context}
    </header>
  );
}
