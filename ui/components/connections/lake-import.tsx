"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowRight } from "lucide-react";
import { LakeCommand, LakeDetails, LakeStep } from "@/components/connections/lake-import-step";

const GUIDE = "https://koda-ai-studio.github.io/agent-bom/deployment/lake-evidence-ingestion/";
const DEPLOY = "https://koda-ai-studio.github.io/agent-bom/deployment/docker/";

function ModeButton({ active, onClick, children }: { active: boolean; onClick: () => void; children: string }) {
  return <button type="button" aria-pressed={active} onClick={onClick}
    className={`rounded-md px-3 py-1 text-xs font-medium transition ${active ? "bg-[color:var(--accent-soft)] text-[color:var(--accent)]" : "text-ink-secondary hover:text-foreground"}`}>{children}</button>;
}

export function LakeImportWorkflow() {
  const [sample, setSample] = useState(true);
  const source = sample ? "lake-pilot/findings.json" : "findings.json";
  const mapping = sample ? "lake-pilot/mapping.json" : "mapping.json";
  const preview = `agent-bom ingest lake ${source} --mapping ${mapping} -o ${sample ? "lake-pilot/" : ""}preview-report.json`;
  const push = `agent-bom ingest lake ${source} --mapping ${mapping} -o ${sample ? "lake-pilot/" : ""}pushed-report.json --push "$AGENT_BOM_CONTROL_PLANE_URL"`;

  return <section className="min-w-0 space-y-3" aria-labelledby="lake-import-title">
    <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
      <div className="min-w-0 flex-1 basis-96">
        <h2 id="lake-import-title" className="text-base font-semibold">From lake export to an investigation</h2>
        <p className="text-xs leading-5 text-ink-secondary">Customer-controlled import of selected finding observations, keeping account, region, observation time and source receipts on the graph.</p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <div className="inline-flex items-center gap-0.5 rounded-lg border border-outline bg-surface-muted p-0.5" role="group" aria-label="Import starting point">
          <ModeButton active={sample} onClick={() => setSample(true)}>Try a sample</ModeButton>
          <ModeButton active={!sample} onClick={() => setSample(false)}>Use your export</ModeButton>
        </div>
        <a href={GUIDE} className="text-xs font-medium underline" target="_blank" rel="noreferrer">Mapping and S3 guide</a>
      </div>
    </header>

    <p className="text-xs leading-5 text-ink-tertiary">
      {sample
        ? <><span className="mr-1.5 rounded border border-[color:var(--severity-medium-border)] bg-[color:var(--severity-medium-bg)] px-1.5 py-px font-medium text-[color:var(--severity-medium)]">Sample</span>Synthetic sample for an isolated pilot. Its two labelled findings demonstrate a shared asset; they do not describe a real cloud account.</>
        : "Export 1–1,000 selected finding records as JSON or NDJSON. Query and mapping notes are under step 1 details."}
    </p>

    <ol className="grid items-start gap-3 lg:grid-cols-[repeat(3,minmax(0,1fr))]" aria-label="Lake activation steps">
      <LakeStep index={1} title="Prepare a snapshot"
        lead={sample ? "Create a private sample directory from the installed CLI." : "Keep your export and mapping on the machine running the CLI."}
        action={sample
          ? <LakeCommand title="Sample setup" text="agent-bom ingest lake-sample --directory lake-pilot" />
          : <a href={GUIDE + "#existing-columns-or-explicit-normalization"} className="inline-flex text-xs underline" target="_blank" rel="noreferrer">Review required fields and mapping example</a>}
        details={sample
          ? <p>No repository checkout or cloud credentials are needed.</p>
          : <><p>Unmapped fields are omitted; numeric severity values need an explicit mapping.</p>
            <p>Select the intended account and resource occurrences in your query, then map the columns. Provider labels record provenance; they do not run warehouse queries.</p></>} />
      <LakeStep index={2} title="Inspect the local report" lead="Validate the full snapshot before sending it."
        action={<LakeCommand title="Local preview" text={preview} />}
        details={<p>Inspect findings, lake_receipt and coverage_warnings in the saved report. Existing files are never overwritten.</p>} />
      <LakeStep index={3} title="Import and investigate" lead="Push the reviewed snapshot to your control plane."
        action={<LakeCommand title="Authenticated import" text={push} />}
        details={<><p>Set AGENT_BOM_CONTROL_PLANE_URL to your API endpoint, including any deployment prefix. Supply AGENT_BOM_PUSH_API_KEY through your secret manager with permission to push scan results.</p>
          <p>Use a new output path on retry. An identical snapshot keeps the same replay key. A failed push retains the report.</p></>} />
    </ol>

    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 rounded-xl border border-[color:var(--border-subtle)] bg-[color:var(--surface)] px-3 py-2">
      <div className="min-w-0 flex-1 basis-80">
        <LakeDetails summary="What successful activation looks like">
          <p>The CLI prints the retained report, stored scan ID and server-recorded graph counts. Follow its scoped Findings and Investigation links, then check the account, region and observation time on the imported asset. A missing graph receipt stays unconfirmed.</p>
          <p>Imported records do not establish collection completeness, current configuration, execution, exploitability or control attestation. Add direct collection when those questions need current evidence.</p>
        </LakeDetails>
      </div>
      <div className="flex flex-wrap gap-4 text-xs">
        <Link href="/findings" className="inline-flex items-center gap-1 underline">Open findings <ArrowRight className="h-3 w-3" /></Link>
        <a href={DEPLOY} target="_blank" rel="noreferrer" className="underline">Set up a self-hosted control plane</a>
      </div>
    </div>
  </section>;
}
