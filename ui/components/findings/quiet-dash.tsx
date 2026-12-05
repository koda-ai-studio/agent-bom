/** An em dash for an absent value; the reason lives in the tooltip and the accessible name. */
export function QuietDash({ reason, className = "" }: { reason: string; className?: string }) {
  return (
    <span data-quiet-dash="" role="img" aria-label={reason} title={reason} className={`cursor-help text-ink-tertiary ${className}`}>
      —
    </span>
  );
}
