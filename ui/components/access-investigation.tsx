"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, type InventoryAssetsResponse } from "@/lib/api";
import { type Family } from "@/lib/access-investigation";
import { useAuthState } from "./auth-provider";
import { GraphLensSwitcher } from "./graph-lens-switcher";
import { AccessTrace } from "./access-trace";
import { AccessInventory, type Selection } from "./access-inventory";
import s from "./access-investigation.module.css";

export default function AccessInvestigation() {
  const { session, loading } = useAuthState();
  const params = useSearchParams();
  const scan = params.get("scan") || undefined;
  const initial = params.get("node") || params.get("root") || "";
  if (loading) return <p role="status">Loading inventory…</p>;
  const tenant = session?.tenant_id;
  return <Investigation key={JSON.stringify([tenant, scan, initial])} tenant={tenant} scan={scan} initial={initial}/>;
}

function Investigation({ tenant, scan, initial }: { tenant: string | undefined; scan: string | undefined; initial: string }) {
  const [selection, setSelection] = useState<Selection>({ search: "", provider: "", type: "", environment: "", cursors: [] });
  const [root, select] = useState(initial);
  const [history, remember] = useState<{id:string; family:Family; reverse:boolean}[]>([]);
  const [page, setPage] = useState<InventoryAssetsResponse | null>();
  const [reverse, setReverse] = useState(true);
  const [family, setFamily] = useState<Family>("Access");
  const [refresh, reload] = useState(0);
  const [scope, pin] = useState<{ id: string; generation: string }>();
  const scanId = scope?.id || scan;

  useEffect(() => {
    const controller = new AbortController();
    const { cursors, type, ...filters } = selection;
    api.getInventoryAssets({ ...filters, scanId, type: type ? [type] : [], limit: 6, cursor: cursors.at(-1) },
      { signal: controller.signal }).then(data => {
      if (controller.signal.aborted) return;
      if (!data.scan_id && !data.assets.length) return setPage(data);
      if (!data.tenant_id || (tenant && tenant !== data.tenant_id) || (scanId && scanId !== data.scan_id)
          || !data.snapshot_generation || (scope && scope.generation !== data.snapshot_generation)) return setPage(null);
      setPage(data);
    }).catch(() => { if (!controller.signal.aborted) setPage(null); });
    return () => controller.abort();
  }, [tenant, scanId, scope, selection, refresh]);
  const first = page?.assets.find(a => a.relationship_count && ["data_store","cloud_resource","role","agent"].includes(a.type));
  const focus = root || first?.id || page?.assets[0]?.id;
  function pivot(id:string) {
    if (!focus || id===focus) return;
    remember(previous=>[...previous.slice(-19),{id:focus, family, reverse}]);
    select(id);
  }
  function back() {
    const previous=history.at(-1);
    if (!previous) return;
    select(previous.id);
    setReverse(previous.reverse);
    setFamily(previous.family);
    remember(history.slice(0,-1));
  }
  function update(next: Selection) {
    remember([]);
    if (page?.snapshot_generation) pin({ id: page.scan_id, generation: page.snapshot_generation });
    select("");
    setPage(undefined);
    setSelection(next);
  }

  return <main className={s.workspace}>
    <div className={s.line}>
      <h1 className="text-lg font-semibold">Investigation</h1>
      <GraphLensSwitcher scanId={page?.scan_id || scanId}/>
      <button onClick={() => { update({ ...selection, cursors: [] }); pin(undefined); reload(refresh+1); }}>Refresh inventory</button>
    </div>
    {page === undefined ? <p role="status">Loading inventory…</p> : page === null
      ? <p role="alert">The snapshot changed or could not be read. Refresh inventory to restart.</p>
      : !page.scan_id ? <p>No inventory snapshot available. Complete a scan to trace access.</p> : <>
        {focus && <section className={s.panel} aria-label="Access investigation">
          <div className={s.line}>
            <div className={s.buttons} role="group" aria-label="Relationship type">
              {(["Access", "Bindings", "Configuration"] as const).map(f =>
                <button key={f} aria-pressed={family===f} onClick={() => setFamily(f)}>{f}</button>)}
            </div>
            <div className={s.buttons} role="group" aria-label="Trace direction">
              {history.length>0 && <button onClick={back} aria-label="Back to previous asset">← Back</button>}
              <button aria-pressed={reverse} onClick={() => setReverse(true)}>Incoming</button>
              <button aria-pressed={!reverse} onClick={() => setReverse(false)}>Outgoing</button>
            </div>
          </div>
          <AccessTrace key={JSON.stringify([page.tenant_id,page.scan_id,page.snapshot_generation,focus,family,reverse])} page={page} root={focus} reverse={reverse} family={family} select={pivot}/>
        </section>}
        <AccessInventory page={page} selection={selection} update={update} focus={focus} select={pivot}/>
      </>}
  </main>;
}
