import { GraphProviderMark } from "@/components/graph-provider-mark";
import type { GraphAssetIdentity } from "@/lib/graph-asset-identity";

export function GraphSourceTag({ identity, compact = false }: { identity: GraphAssetIdentity; compact?: boolean }) {
  const {source, basis} = identity;
  if (!source) return null;
  if (compact) return <GraphProviderMark source={source} attributes={basis} className="graph-provider-mark-inline h-5 w-5 text-[20px]" />;
  return <GraphProviderMark source={source} attributes={basis} details={identity.details}
    className="graph-provider-mark-inline h-6 w-6 text-2xl focus-visible:ring-2" />;
}
