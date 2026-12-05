"use client";

import { Check, ClipboardCopy, MoreHorizontal } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { createPortal } from "react-dom";

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Clipboard can be denied or unavailable in an insecure context.
    return false;
  }
}

const stop = (event: MouseEvent) => event.stopPropagation();

/** Copies the scanner-provided verify command. Render it only when a command exists. */
export function VerifyFixButton({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);
  return (
    <button
      type="button"
      title={`Copy verify command: ${command}`}
      aria-label={copied ? "Verify fix command copied" : "Verify fix: copy command"}
      onClick={async (event) => { stop(event); setCopied(await copyText(command)); }}
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-outline px-2 py-1 text-[11px] font-medium text-ink-secondary transition hover:border-outline-strong hover:text-foreground"
    >
      {copied ? <Check className="h-3 w-3" aria-hidden="true" /> : <ClipboardCopy className="h-3 w-3" aria-hidden="true" />}
      {copied ? "Copied" : "Verify fix"}
    </button>
  );
}

interface MenuItem { label: string; onSelect: () => void | Promise<void>; disabled?: boolean; title?: string | undefined }

/** Row overflow menu. Portaled so the table's clipped scroller never cuts it off. */
export function FindingRowMenu({ findingId, onInvestigate, onRequestException, canRequestException, exceptionPending }: {
  findingId: string;
  onInvestigate: () => void;
  onRequestException: () => void | Promise<void>;
  canRequestException: boolean;
  exceptionPending: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState({ top: 0, right: 0 });
  const trigger = useRef<HTMLButtonElement | null>(null);
  const menu = useRef<HTMLDivElement | null>(null);
  const close = useCallback((restoreFocus: boolean) => {
    setOpen(false);
    if (restoreFocus) trigger.current?.focus();
  }, []);
  const items: MenuItem[] = [
    { label: "Investigate", onSelect: onInvestigate },
    exceptionPending
      ? { label: "Exception approval pending", onSelect: () => undefined, disabled: true, title: "An exception request for this finding awaits admin approval" }
      : { label: "Request exception", onSelect: onRequestException, disabled: !canRequestException,
        title: canRequestException ? "Request a false-positive exception; an admin approves it" : "Contributor role required to request exceptions" },
    { label: "Copy ID", onSelect: () => { void copyText(findingId); } },
  ];

  useLayoutEffect(() => {
    if (!open) return;
    menu.current?.querySelector<HTMLButtonElement>("[role=menuitem]:not([disabled])")?.focus();
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: Event) => {
      const target = event.target as Node;
      if (!menu.current?.contains(target) && !trigger.current?.contains(target)) close(false);
    };
    const onScroll = () => close(false);
    document.addEventListener("mousedown", onPointer);
    window.addEventListener("resize", onScroll);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      window.removeEventListener("resize", onScroll);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open, close]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const enabled = [...(menu.current?.querySelectorAll<HTMLButtonElement>("[role=menuitem]:not([disabled])") ?? [])];
    const index = enabled.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "Escape") { event.preventDefault(); close(true); }
    else if (event.key === "Tab") close(false);
    else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      enabled[(index + step + enabled.length) % enabled.length]?.focus();
    }
  };

  return (
    <>
      <button
        ref={trigger}
        type="button"
        aria-label={`Actions for ${findingId}`}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={(event) => {
          stop(event);
          if (open) { close(false); return; }
          const rect = event.currentTarget.getBoundingClientRect();
          setPosition({ top: rect.bottom + 4, right: Math.max(8, window.innerWidth - rect.right) });
          setOpen(true);
        }}
        className="inline-flex h-7 w-7 items-center justify-center rounded-md text-ink-tertiary transition hover:bg-surface-elevated hover:text-foreground aria-expanded:bg-surface-elevated"
      >
        <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
      </button>
      {open ? createPortal(
        <div
          ref={menu}
          role="menu"
          aria-label={`Actions for ${findingId}`}
          onKeyDown={onKeyDown}
          onClick={stop}
          style={{ position: "fixed", top: position.top, right: position.right }}
          className="z-50 min-w-[12rem] rounded-lg border border-outline bg-surface-elevated p-1 shadow-lg"
        >
          {items.map((item) => (
            <button
              key={item.label}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              title={item.title}
              onClick={async () => { close(true); await item.onSelect(); }}
              className="block w-full rounded-md px-2.5 py-1.5 text-left text-xs text-ink-secondary hover:bg-surface hover:text-foreground focus:bg-surface focus:text-foreground focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
            >
              {item.label}
            </button>
          ))}
        </div>,
        document.body,
      ) : null}
    </>
  );
}
