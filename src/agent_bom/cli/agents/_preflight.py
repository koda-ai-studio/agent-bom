"""Preflight helpers extracted from the main scan command.

These helpers keep the public ``agent_bom.cli.agents`` interface stable while
pulling the high-branching preflight stages out of the main command body:

- dry-run access/data audit rendering
- IaC-only fast path execution
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from agent_bom.cli.agents._context import ScanContext
from agent_bom.cli.agents._output import render_output
from agent_bom.core.severity import severity_at_or_above
from agent_bom.models import AIBOMReport
from agent_bom.output.console_iac import DEFAULT_IAC_TABLE_LIMIT, iac_severity_summary, print_iac_findings_table


def _print_scanner_verdicts(con: Any, verdicts: list) -> None:
    """Render a compact scanner capability table (--verbose only)."""
    con.print("\n  [dim]Scanner capability[/dim]")
    for v in verdicts:
        if v.status == "ran":
            icon, style = "✓", "green"
            detail = f"{v.files_scanned} file(s)" + (f" ({v.reason})" if v.reason else "")
        elif v.status == "not-applicable":
            icon, style = "—", "dim"
            detail = "no targets"
        else:  # disabled
            icon, style = "✗", "red"
            detail = v.reason or "locked out"
        con.print(f"  [{style}]{icon}[/{style}]  {v.scanner_id:<18} [{style}]{detail}[/{style}]")


def _model_serving_reads(ollama_flag: bool, ollama_host: str | None, serving_targets: tuple[tuple[str, str, str | None], ...]) -> list[str]:
    from agent_bom.cloud.serving_runtimes import SERVING_RUNTIMES

    ollama = [
        f"  [green]Would query:[/green]  Ollama API ({ollama_host or 'http://localhost:11434'}/api/tags) + ~/.ollama/models manifests"
    ]
    return (ollama if ollama_flag else []) + [
        f"  [green]Would query:[/green]  {runtime} endpoint {endpoint} "
        f"({SERVING_RUNTIMES[runtime].method} {SERVING_RUNTIMES[runtime].path})"
        f"{f', bearer token from {token_env}' if token_env else ''}"
        for runtime, endpoint, token_env in serving_targets
    ]


def emit_dry_run_plan(
    con: Any,
    *,
    inventory: str | None,
    no_discover: bool,
    project: str | None,
    config_dir: str | None,
    code_paths: tuple,
    ai_inventory_paths: tuple,
    tf_dirs: tuple,
    agent_projects: tuple,
    jupyter_dirs: tuple,
    model_dirs: tuple,
    dataset_dirs: tuple,
    scan_pii: bool,
    training_dirs: tuple,
    gha_path: str | None,
    skill_paths: tuple,
    no_skill: bool,
    skill_only: bool,
    images: tuple,
    aws: bool,
    aws_region: str | None,
    no_aws_lambda: bool,
    aws_include_eks: bool,
    aws_include_step_functions: bool,
    aws_include_ec2: bool,
    aws_include_iam: bool,
    azure_flag: bool,
    gcp_flag: bool,
    gcp_project: str | None,
    databricks_flag: bool,
    snowflake_flag: bool,
    coreweave_flag: bool,
    nebius_flag: bool,
    hf_flag: bool,
    wandb_flag: bool,
    mlflow_flag: bool,
    openai_flag: bool,
    ollama_flag: bool,
    ollama_host: str | None,
    mcp_registry_flag: bool,
    snyk_flag: bool,
    enrich: bool,
    serving_targets: tuple[tuple[str, str, str | None], ...] = (),
) -> None:
    """Render the dry-run access plan and data-audit block."""
    from agent_bom.discovery import get_all_discovery_paths

    con.print("\n[bold cyan]🔍 Dry-run — access plan (no files read, no queries made)[/bold cyan]\n")
    reads: list[str] = []
    if inventory:
        reads.append(f"  [green]Would read:[/green]   {inventory}")
    if project:
        reads.append(f"  [green]Would read:[/green]   {project}  (agent configs)")
    if config_dir:
        reads.append(f"  [green]Would read:[/green]   {config_dir}  (config directory)")
    if no_discover:
        reads.append("  [dim]Ambient discovery:[/dim] disabled (--no-discover)")
    if not reads:
        for client, path in get_all_discovery_paths():
            reads.append(f"  [green]Would read:[/green]   {path}  ({client})")
    for cp in code_paths:
        reads.append(f"  [green]Would scan:[/green]   {cp}  (SAST via semgrep)")
    for aip in ai_inventory_paths:
        reads.append(f"  [green]Would scan:[/green]   {aip}  (AI component source scan)")
    for tf_dir in tf_dirs:
        reads.append(f"  [green]Would read:[/green]   {tf_dir}  (Terraform .tf files)")
    for ap in agent_projects:
        reads.append(f"  [green]Would read:[/green]   {ap}  (Python agent project)")
    for jdir in jupyter_dirs:
        reads.append(f"  [green]Would read:[/green]   {jdir}  (Jupyter notebooks *.ipynb)")
    for mdir in model_dirs:
        reads.append(f"  [green]Would read:[/green]   {mdir}  (ML model files .gguf, .safetensors, .onnx, .pt, etc.)")
    for ddir in dataset_dirs:
        label = "dataset cards + PII scan (CSV/JSON/JSONL)" if scan_pii else "dataset cards: dataset_info.json, README.md, .dvc"
        reads.append(f"  [green]Would read:[/green]   {ddir}  ({label})")
    for tdir in training_dirs:
        reads.append(f"  [green]Would read:[/green]   {tdir}  (training pipelines: MLflow, Kubeflow, W&B)")
    if gha_path:
        reads.append(f"  [green]Would read:[/green]   {gha_path}/.github/workflows/  (GitHub Actions)")
    for sp in skill_paths:
        reads.append(f"  [green]Would read:[/green]   {sp}  (skill/instruction file)")
    if no_skill:
        reads.append("  [dim]Skill scanning:[/dim]   disabled (--no-skill)")
    elif not skill_paths and not no_discover:
        reads.append("  [green]Would discover:[/green] skill files (CLAUDE.md, .cursorrules, etc.)")
    if skill_only:
        reads.append("  [bold cyan]Mode:[/bold cyan]           skill-only (skipping agent/package/CVE scanning)")
    for img in images:
        reads.append(f"  [green]Would scan:[/green]   docker image {img}  (via grype → syft → docker)")
    if aws:
        reads.append(f"  [green]Would query:[/green]  AWS Bedrock/Lambda/ECS APIs ({aws_region or 'default region'})")
        if not no_aws_lambda:
            reads.append(f"  [green]Would query:[/green]  AWS Lambda ListFunctions API ({aws_region or 'default region'})")
        if aws_include_eks:
            reads.append("  [green]Would query:[/green]  AWS EKS ListClusters + kubectl pod discovery")
        if aws_include_step_functions:
            reads.append("  [green]Would query:[/green]  AWS Step Functions ListStateMachines API")
        if aws_include_ec2:
            reads.append("  [green]Would query:[/green]  AWS EC2 DescribeInstances API (tag-filtered)")
        if aws_include_iam:
            reads.append("  [green]Would query:[/green]  AWS IAM GetRole + ListAttachedRolePolicies APIs")
    if azure_flag:
        reads.append("  [green]Would query:[/green]  Azure AI Foundry/Container Apps APIs")
    if gcp_flag:
        reads.append(f"  [green]Would query:[/green]  GCP Vertex AI/Cloud Run APIs ({gcp_project or 'default project'})")
    if databricks_flag:
        reads.append("  [green]Would query:[/green]  Databricks Clusters/Libraries APIs")
    if snowflake_flag:
        reads.append("  [green]Would query:[/green]  Snowflake Cortex Agents/MCP Servers/Search/Snowpark/Streamlit APIs")
    if coreweave_flag:
        reads.append("  [green]Would query:[/green]  CoreWeave VirtualServer/InferenceService CRDs, GPU pods, InfiniBand jobs via kubectl")
    if nebius_flag:
        reads.append("  [green]Would query:[/green]  Nebius K8s/Container APIs")
    if hf_flag:
        reads.append("  [green]Would query:[/green]  Hugging Face Hub Models/Spaces/Endpoints APIs")
    if wandb_flag:
        reads.append("  [green]Would query:[/green]  W&B Runs/Artifacts/Model Registry APIs")
    if mlflow_flag:
        reads.append("  [green]Would query:[/green]  MLflow Tracking Server (models, experiments)")
    if openai_flag:
        reads.append("  [green]Would query:[/green]  OpenAI fine-tuning jobs API")
    reads.extend(_model_serving_reads(ollama_flag, ollama_host, serving_targets))
    if mcp_registry_flag:
        reads.append("  [green]Would query:[/green]  https://registry.modelcontextprotocol.io/v0/servers  (Official MCP Registry, no auth)")
    if snyk_flag:
        reads.append("  [green]Would query:[/green]  https://api.snyk.io/rest/  (Snyk vulnerability enrichment)")
    for line in reads:
        con.print(line)
    con.print()
    con.print("  [dim]Would query:[/dim]  https://api.osv.dev/v1/querybatch  (batch CVE lookup, no auth required)")
    con.print("  [dim]Would query:[/dim]  https://api.first.org/data/v1/epss  (exploit probability, CVE IDs only)")
    con.print("  [dim]Would query:[/dim]  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if enrich:
        con.print("  [dim]Would query:[/dim]  https://services.nvd.nist.gov/rest/json/cves/2.0  (CVSS v4)")
    con.print()

    con.print("[bold cyan]📋 Data Audit — what is extracted and transmitted[/bold cyan]\n")
    con.print("  [bold]Extracted from config files:[/bold]")
    con.print('    • Server names (e.g. "filesystem", "github")')
    con.print('    • Commands and arguments (e.g. "npx @modelcontextprotocol/server-filesystem")')
    con.print('    • Environment variable [bold]NAMES only[/bold] (e.g. "OPENAI_API_KEY")')
    con.print("    • [dim]Values are read in memory only to spot a literal secret; never stored, logged or sent[/dim]")
    con.print()
    con.print("  [bold]Sent to vulnerability APIs:[/bold]")
    con.print('    • Package name + version only (e.g. "express@4.17.1")')
    con.print("    • [dim]No file paths, config contents, env var values, hostnames, or IP addresses[/dim]")
    con.print()
    con.print("  [bold]Credential detection (name-only pattern matching):[/bold]")
    con.print("    • Credential words: KEY, TOKEN, SECRET, PASSWORD, CREDENTIAL, AUTHORIZATION")
    con.print("    • Credential-shaped names: DATABASE_URL, CONN_STR, CA_CERT, CLIENT_CERTIFICATE")
    con.print("    • AUTH_MODE, CERTIFICATE_PATH, DB_CONNECTION_POOL_SIZE, and KEYBOARD_LAYOUT are not credentials")
    con.print("    • [dim]Names flag credentials; a value is checked only to tell a literal secret from a ${VAR} reference[/dim]")
    con.print()
    con.print("  [bold green]✓ agent-bom is read-only.[/bold green] It never writes to configs or executes MCP servers.")
    con.print("  [bold green]✓ Credential values never leave this machine.[/bold green] Only env var names appear in reports.")
    con.print(
        "  See [link=https://github.com/koda-ai-studio/agent-bom/blob/main/docs/PERMISSIONS.md]PERMISSIONS.md[/link] for the trust model."
    )


def iac_unevaluated_note(iac_path: str, result: Any) -> str | None:
    """Console line for a path whose files no IaC rule module evaluated, else ``None``.

    Zero findings is only "clean" when a scanner actually ran; a file type
    with no rule module must read as not evaluated.
    """
    if result.findings:
        return None
    if result.not_evaluated:
        names = ", ".join(result.not_evaluated)
        return f"  [yellow]![/yellow] {iac_path}: not evaluated (no IaC rule module for {names})"
    if not result.evaluated:
        return f"  [yellow]![/yellow] {iac_path}: not evaluated (no supported IaC files found)"
    return None


def iac_partial_coverage_notes(iac_path: str, result: Any) -> list[str]:
    """Console lines for scanners that ran with reduced coverage (e.g. Helm rendering skipped)."""
    return [
        f"  [yellow]![/yellow] {iac_path}: {v.scanner_id} partial — {v.reason}"
        for v in result.verdicts
        if v.status == "ran" and "skipped" in (v.reason or "")
    ]


def _print_iac_path_result(con: Any, iac_path: str, result: Any) -> None:
    if result.findings:
        con.print(f"  [red]⚠[/red]  {iac_path}: {len(result.findings)} finding(s) ({iac_severity_summary(result.findings)})")
    elif note := iac_unevaluated_note(iac_path, result):
        con.print(note)
    else:
        con.print(f"  [green]✓[/green] {iac_path}: no misconfigurations")
    for coverage_note in iac_partial_coverage_notes(iac_path, result):
        con.print(coverage_note)


def run_iac_only_scan(
    *,
    con: Any,
    iac_paths: tuple,
    k8s_live: bool,
    k8s_live_namespace: str,
    k8s_live_all_namespaces: bool,
    k8s_live_context: str | None,
    output: str | None,
    output_format: str,
    no_tree: bool,
    quiet: bool,
    no_color: bool,
    open_report: bool,
    compliance_export: str | None,
    mermaid_mode: str,
    push_gateway: str | None,
    otel_endpoint: str | None,
    baseline: str | None,
    delta_mode: bool,
    verbose: bool,
    exclude_unfixable: bool,
    fixable_only: bool,
    fail_on_severity: str | None,
    ignore_file: str | None = None,
    policy: str | None = None,
) -> None:
    """Execute the dedicated IaC-only scan path and exit from the main command."""
    from agent_bom.cli.agents._iac_controls import IaCRun

    iac_ctx = ScanContext(con=con)
    iac_run = IaCRun.load(deployment_mode="standalone", ignore_file=ignore_file, policy_path=policy)
    k8s_posture_evidence: dict | None = None

    if iac_paths:
        con.print(f"\n[bold blue]Scanning {len(iac_paths)} path(s) for IaC misconfigurations...[/bold blue]\n")
        for iac_path in iac_paths:
            result = iac_run.scan(iac_path)
            iac_run.add(result)
            _print_iac_path_result(con, iac_path, result)
        if verbose and iac_run.verdicts:
            _print_scanner_verdicts(con, iac_run.verdicts)

    if k8s_live:
        k8s_posture_evidence = _scan_live_posture(con, iac_run, k8s_live_namespace, k8s_live_all_namespaces, k8s_live_context)

    if output_format == "console" and not output and not quiet:
        print_iac_findings_table(con, iac_run.findings, limit=None if verbose else DEFAULT_IAC_TABLE_LIMIT)
    iac_run.print_summary(con, verbose=verbose)

    iac_report = AIBOMReport(agents=[], blast_radii=[])
    iac_report.iac_findings_data = iac_run.payload(schema_version="1.0", document_type="IAC-FINDINGS", spec_version="1.0")
    if k8s_posture_evidence is not None:
        # Persist the honest posture evidence envelope (benchmark provenance +
        # per-collector execution state) alongside the findings so downstream
        # JSON consumers can distinguish evaluated from unevaluable collection.
        iac_report.iac_findings_data["k8s_posture"] = k8s_posture_evidence
    iac_ctx.report = iac_report
    iac_ctx.iac_findings_data = iac_report.iac_findings_data

    if output_format == "json" or (output and output_format == "console"):
        out_data = json.dumps(iac_report.iac_findings_data, indent=2)
        if output and output != "-":
            Path(output).write_text(out_data, encoding="utf-8")
            con.print(f"\n[green]IaC report written[/green] → {output}", soft_wrap=True)
        else:
            click.echo(out_data)
    elif output_format != "console":
        render_output(
            iac_ctx,
            output=output,
            output_format=output_format,
            no_tree=no_tree,
            quiet=quiet,
            no_color=no_color,
            open_report=open_report,
            compliance_export=compliance_export,
            mermaid_mode=mermaid_mode,
            push_gateway=push_gateway,
            otel_endpoint=otel_endpoint,
            baseline=baseline,
            delta_mode=delta_mode,
            verbose=verbose,
            exclude_unfixable=exclude_unfixable,
            fixable_only=fixable_only,
        )

    policy_failed = iac_run.policy_result is not None and not iac_run.policy_result["passed"]
    if policy_failed or (fail_on_severity and any(severity_at_or_above(f.severity, fail_on_severity) for f in iac_run.findings)):
        sys.exit(1)


def _scan_live_posture(con: Any, iac_run: Any, namespace: str, all_namespaces: bool, context: str | None) -> dict:
    """Live cluster posture: findings join the run (exceptions applied); returns the evidence envelope."""
    from agent_bom.k8s import CollectorState, K8sPostureStatus, scan_live_cluster_posture_with_evidence

    con.print("\n[bold blue]Inspecting live Kubernetes cluster posture...[/bold blue]\n")
    posture = scan_live_cluster_posture_with_evidence(namespace=namespace, all_namespaces=all_namespaces, context=context)
    evidence = posture.to_evidence_dict()
    benchmark = evidence["benchmark"]
    con.print(
        f"  benchmark: {benchmark['benchmark_name']} v{benchmark['benchmark_version']} (vendor-asserted; recommendation identifiers only)"
    )

    # Surface every collector that could not be evaluated so a denied/partial/
    # timeout read is explicit — it is never silently rendered as a clean pass.
    for collector in posture.collectors:
        if collector.state in {CollectorState.UNEVALUABLE, CollectorState.FAILED}:
            label = "unevaluable" if collector.state is CollectorState.UNEVALUABLE else "failed"
            con.print(f"  [yellow]○[/yellow] {collector.collector_id}: {label} — {collector.message or 'read not evaluable'}")

    if posture.status is K8sPostureStatus.FAILED:
        detail = next((collector.message for collector in posture.collectors if collector.message), "collection failed")
        con.print(f"  [red]✗[/red] live cluster posture unavailable: {detail}")
        raise SystemExit(1)

    # A single denied read no longer aborts the run — evaluated collectors
    # still contribute findings and the run is reported as partial.
    iac_run.add_live(posture.findings)
    if posture.findings:
        con.print(f"  [red]⚠[/red]  live cluster posture: {len(posture.findings)} finding(s) ({iac_severity_summary(posture.findings)})")
    else:
        con.print("  [green]✓[/green] live cluster posture: no misconfigurations in evaluated collectors")
    if posture.status is K8sPostureStatus.PARTIAL:
        con.print("  [yellow]partial coverage[/yellow] — some reads were unevaluable; absence of findings there is not a pass")
    return evidence
