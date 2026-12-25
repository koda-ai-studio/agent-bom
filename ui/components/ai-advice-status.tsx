"use client";

import { useEffect, useState } from "react";

import { AIStatusNotice, type AIStatus } from "@/components/ai-advice";
import { useDemoDataView } from "@/components/shell-deployment-context";
import { getAIStatus } from "@/lib/api-ai-advice";

/** Reads the tenant's AI state once. If it cannot load, the page says nothing rather than guessing. */
export function AIAdviceStatusLine() {
  const demo = useDemoDataView();
  const [status, setStatus] = useState<AIStatus | null>(null);
  useEffect(() => {
    if (demo) return;
    let active = true;
    getAIStatus().then(
      (body) => {
        if (active) setStatus(body as AIStatus);
      },
      () => undefined,
    );
    return () => {
      active = false;
    };
  }, [demo]);
  return demo ? null : <AIStatusNotice status={status} />;
}
