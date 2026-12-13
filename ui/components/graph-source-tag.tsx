import { GraphProviderMark } from "@/components/graph-provider-mark";
import type { GraphAssetIdentity } from "@/lib/graph-asset-identity";

export function GraphSourceTag({ identity, compact = false }: { identity: GraphAssetIdentity; compact?: boolean }) {
  const {source, basis} = identity;
  if (!source) return null;
  return <span className="inline-flex max-w-[152px] items-center gap-1 rounded-full border border-outline bg-surface px-1 py-0.5 text-xs font-medium text-ink-secondary">
    <GraphProviderMark source={source} attributes={basis} className="graph-provider-mark-inline h-5 w-5 text-[20px]" />
    {!compact && <span title={source.label} className="truncate pr-1">{source.label}</span>}
  </span>;
}
