import { useState } from "react";
import { roleBindings } from "@/lib/access-bindings";
import type { UnifiedEdge } from "@/lib/graph-schema";
import s from "./access-investigation.module.css";

const PAGE = 3;

export function AccessBindings({ edge }: { edge: UnifiedEdge }) {
  const [offset, setOffset] = useState(0);
  const rows = roleBindings(edge);
  if (!rows.length) return null;
  return <section aria-label="Recorded assignments" className={s.review}>
    <div className={s.line}>
      <strong>{rows.length} recorded {rows.length === 1 ? "role" : "roles"}</strong>
      {rows.length > PAGE && <div className={s.buttons}>
        <button disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Previous roles</button>
        <small>{offset + 1}–{Math.min(offset + PAGE, rows.length)} of {rows.length} · {PAGE} per page</small>
        <button disabled={offset + PAGE >= rows.length} onClick={() => setOffset(offset + PAGE)}>Next roles</button>
      </div>}
    </div>
    {rows.slice(offset, offset + PAGE).map((row, i) => <div className={s.receipt} key={offset + i}>
      <strong>{row.provider === "azure" ? "Azure" : "GCP"} · {row.role_name || row.role_id}</strong>
      {row.conditional && <p>Conditional · Check the policy expression before evaluating access.</p>}
      <p>Scope · {row.scope}</p>
      <details><summary>Assignment references</summary>
        <p>Role ID · {row.role_id}</p><p>Binding ID · {row.binding_id}</p>
      </details>
    </div>)}
  </section>;
}
