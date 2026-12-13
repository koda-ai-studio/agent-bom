"use client";

import { GraphCountHint } from "@/components/graph-count-hint";
import { useState, type CSSProperties } from "react";
import type { AgentSource } from "@/lib/agent-source";
import { providerMarkBasis } from "@/lib/provider-basis";

/**
 * A vendor logo on a contrasting plate in both themes. The outer border
 * separates it from the node; a dashed outline identifies an inherited provider.
 */
export function GraphProviderMark({ source, attributes, className = "", style, details }: {
  source: AgentSource;
  attributes?: Record<string, unknown> | undefined;
  className?: string;
  style?: CSSProperties;
  details?: string;
}) {
  const [failedSrc, setFailedSrc] = useState<string | null>(null);
  const basis = providerMarkBasis(source, attributes);
  const mark = (
    <span role="img" aria-label={basis.title} title={details === undefined ? basis.title : ""} tabIndex={details === undefined ? undefined : 0}
      data-agent-source={source.id} data-agent-source-badge="true" data-graph-source-badge="true"
      data-provider-basis={basis.inherited ? "inherited" : "declared"}
      className={`graph-provider-mark ${source.darkMark ? "graph-provider-mark-dark" : ""} ${source.appIcon ? "graph-provider-mark-app" : ""} ${className}`} style={style}>
      {source.src && !source.badgeMonogram && source.src !== failedSrc
        // eslint-disable-next-line @next/next/no-img-element
        ? <img src={source.src} alt="" className={`graph-provider-mark-glyph graph-provider-mark-glyph-${source.id}`} onError={() => setFailedSrc(source.src)} />
        : <span className="text-[0.4em] font-semibold leading-none">{source.monogram}</span>}
    </span>
  );
  return details === undefined ? mark : <GraphCountHint text={basis.title + details}>{mark}</GraphCountHint>;
}
