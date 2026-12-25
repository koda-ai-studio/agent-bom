import Link from "next/link";
import { AccessProvider } from "./access-provider";
import type { InventoryAssetsResponse } from "@/lib/api";
import { assetIcon } from "@/lib/asset-icon-registry";
import s from "./access-investigation.module.css";

export type Selection = { provider: string; type: string; environment: string; search: string; cursors: string[] };
export function AccessInventory({ page, selection, update, focus, select }: {
  page: InventoryAssetsResponse; selection: Selection; update: (next: Selection) => void;
  focus: string | undefined; select: (id: string) => void;
}) {
  const { cursors } = selection;
  const next = page.pagination.next_cursor;
  return <section className={s.panel} aria-label="Asset inventory">
    <div className={s.line}>
      <h2>{page.pagination.total.toLocaleString()} matching {page.pagination.total === 1 ? "asset" : "assets"}</h2>
      <small>Snapshot · {page.scan_id} · {page.created_at?.slice(0,10)}</small>
    </div>
    <form className={s.line} onSubmit={e => {
      e.preventDefault();
      const data = new FormData(e.currentTarget);
      update({ ...selection, search: String(data.get("search")).trim(), cursors: [] });
    }}>
      <input aria-label="Search assets" type="search" name="search" defaultValue={selection.search} placeholder="Asset name or ID"/>
      <button>Search</button>
      {(["provider","environment","type"] as const).map(key => <select aria-label={key} key={key} value={selection[key]}
        onChange={e => update({ ...selection, [key]: e.target.value, cursors: [] })}>
        <option value="">All {key}s</option>
        {page.facets[key].buckets.map(({ value, count }) => value && <option key={value} value={value}>{value.replaceAll("_"," ")} · {count}</option>)}
      </select>)}
      <button type="button" onClick={() => update({provider:"", type:"", environment:"", search:"", cursors:[]})}>Reset</button>
    </form>
    {page.assets.length === 0 && <p>No matching assets. Reset the filters to search the whole snapshot.</p>}
    {page.assets.map(asset => {
      const Icon = assetIcon({entityType: asset.type, attributes: asset.attributes});
      const { account_id: account, owner } = asset.attributes ?? {};
      const count = asset.finding_summary?.total;
      const severity = asset.finding_summary?.top_severity;
      return <div key={asset.id} className={s.item}>
      <button title={asset.id} aria-pressed={asset.id===focus} className={s.row} onClick={() => select(asset.id)}>
        <Icon className="size-4" aria-hidden="true"/>
        <strong>{asset.name || asset.id}</strong>
        <span>{asset.type.replaceAll("_"," ")}</span>
        <span><AccessProvider provider={asset.provider}/>{[asset.provider, typeof account==="string" && account, asset.environment].filter(Boolean).join(" · ") || (typeof owner === "string" && owner) || asset.source || "Scope unknown"}</span>
        <span>{asset.relationship_count} {asset.relationship_count === 1 ? "link" : "links"}</span>
      </button>
      {Number.isSafeInteger(count) && count >= 0 &&
        <Link className={s.findings} href={`/findings?${new URLSearchParams({scan:page.scan_id,asset:asset.id})}`}>
          {count} {count===1 ? "finding" : "findings"}{count>0 && severity && severity!=="unknown" ? " · "+severity : ""}
        </Link>}
      </div>;
    })}
    <div className={s.buttons}>
      <button disabled={!cursors.length} onClick={() => update({...selection,cursors:cursors.slice(0,-1)})}>Previous</button>
      <span>Page {cursors.length+1} · {page.pagination.limit} per page</span>
      <button disabled={!next} onClick={() => next && update({...selection,cursors:[...cursors,next]})}>Next</button>
    </div>
  </section>;
}
