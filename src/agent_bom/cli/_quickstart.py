"""Quickstart lane for first-run onboarding."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict, cast
from urllib.parse import urlencode

import click

from agent_bom.cli import _ui_handoff
from agent_bom.cli._tenant import resolve_cli_tenant_id
from agent_bom.output.report_packing import load_report_document
from agent_bom.samples import write_first_run_sample
from agent_bom.storage import state_home

QUICKSTART_SCAN_TIMEOUT_SECONDS = 300


def _durable_local_control_plane_db() -> Path:
    """Resolve the durable control-plane default within the configured state directory."""
    return state_home.state_path("control-plane.db")


class _GraphReceipt(TypedDict):
    scan_id: str
    nodes: int
    edges: int


class _Handoff(TypedDict):
    control_plane_db: Path
    graph_db: Path
    graph_url: str
    exit_code: int


# A scan that persisted its graph but exited 1 only because coverage is partial
# (for example a stale local vulnerability DB) still hands off; exit stays 1.
PARTIAL_COVERAGE_EXIT_CODE = 1
_MAX_COVERAGE_ISSUES_SHOWN = 3


@click.command("quickstart")
@click.option(
    "--project",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Activate evidence from this project instead of sample data.",
)
@click.option("--evidence-dir", type=click.Path(path_type=Path), help="New private directory outside the project for this run's evidence.")
@click.option("--dry-run", is_flag=True, help="Print the onboarding plan without writing files or starting services.")
@click.option(
    "--offline",
    is_flag=True,
    help="Avoid network calls; with --run, inventory and graph the sample without package-CVE lookup.",
)
@click.option(
    "--sample-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("agent-bom-first-run"),
    show_default=True,
    help="Directory used for the bundled sample stack.",
)
@click.option("--write-sample", is_flag=True, help="Write the bundled sample stack before printing next steps.")
@click.option("--force", is_flag=True, help="Overwrite files when used with --write-sample or --run.")
@click.option(
    "--run",
    "execute",
    is_flag=True,
    help="Execute the onboarding: write the sample stack, run a graph-persisting scan, and seed a baseline gateway policy.",
)
@click.option(
    "--gateway-policy/--no-gateway-policy",
    default=True,
    show_default=True,
    help="With --run, render the secure-by-default gateway baseline policy.",
)
@click.option(
    "--gateway-mode",
    type=click.Choice(["audit", "enforce"], case_sensitive=False),
    default="audit",
    show_default=True,
    help="Enforcement mode for the seeded gateway baseline policy (audit warns before enforcing).",
)
@click.option("--port", type=click.IntRange(1, 65535), default=8422, show_default=True, help="Port suggested for the local API/UI handoff.")
@click.option(
    "--open",
    "open_ui",
    is_flag=True,
    help="With --run, start the local server when onboarding finishes and open this scan's security graph in the browser.",
)
def quickstart_cmd(
    project: Path | None,
    evidence_dir: Path | None,
    dry_run: bool,
    offline: bool,
    sample_dir: Path,
    write_sample: bool,
    force: bool,
    execute: bool,
    gateway_policy: bool,
    gateway_mode: str,
    port: int,
    open_ui: bool,
) -> None:
    """Print — or with --run, execute — a local first-run onboarding path."""
    _reject_conflicting_flags(dry_run=dry_run, write_sample=write_sample, execute=execute, open_ui=open_ui, project=project)

    if project is not None:
        from agent_bom.cli._project_activation import activate_project

        sample_options = ("sample_dir", "write_sample", "force", "gateway_policy", "gateway_mode")
        context = click.get_current_context()
        if any(context.get_parameter_source(name) == click.core.ParameterSource.COMMANDLINE for name in sample_options):
            raise click.UsageError("Sample and gateway options apply only to sample quickstart, not --project.")
        activate_project(project=project, evidence_dir=evidence_dir, offline=offline, execute=execute, port=port)
        return
    if evidence_dir is not None:
        raise click.UsageError("--evidence-dir requires --project.")

    if execute:
        handoff = _run_quickstart(
            sample_dir=sample_dir,
            offline=offline,
            force=force,
            gateway_policy=gateway_policy,
            gateway_mode=gateway_mode,
            port=port,
            open_ui=open_ui,
        )
        if open_ui:
            _open_dashboard(handoff, port=port)
        if handoff["exit_code"]:
            raise click.exceptions.Exit(handoff["exit_code"])
        return

    if write_sample:
        try:
            written = write_first_run_sample(sample_dir, force=force)
        except FileExistsError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Wrote {len(written)} sample files to {sample_dir}")
        click.echo("")

    scan_command = _sample_scan_command(sample_dir, offline=offline)

    click.echo("agent-bom quickstart")
    click.echo("")
    click.echo("Local scan:")
    click.echo("  agent-bom scan --demo --offline")
    click.echo("")
    click.echo("Sample data:")
    if dry_run:
        click.echo(f"  agent-bom quickstart --write-sample --sample-dir {sample_dir}")
    else:
        click.echo(f"  agent-bom samples first-run --target {sample_dir}")
    click.echo(f"  {scan_command}")
    click.echo("")
    click.echo("Local API/UI (one command):")
    control_plane_db, graph_db = _resolve_quickstart_databases(dict(os.environ))
    click.echo(f"  {_control_plane_command(control_plane_db=control_plane_db, graph_db=graph_db, port=port)}")
    for line in local_auth_note_lines():
        click.echo(line)
    click.echo(f"  API docs: http://127.0.0.1:{port}/docs")
    click.echo(f"  UI:       http://127.0.0.1:{port}/")
    click.echo("")
    click.echo("One command:")
    click.echo("  agent-bom quickstart --run        # writes sample, scans, seeds gateway policy")
    click.echo("")
    click.echo("Everything in this lane can run locally. Use 'agent-bom[all]' for all first-run extras; MLflow remains separate.")


def _reject_conflicting_flags(*, dry_run: bool, write_sample: bool, execute: bool, open_ui: bool, project: Path | None) -> None:
    if dry_run and write_sample:
        raise click.UsageError("--dry-run cannot be combined with --write-sample.")
    if dry_run and execute:
        raise click.UsageError("--dry-run cannot be combined with --run.")
    if open_ui and not execute:
        raise click.UsageError("--open requires --run.")
    if open_ui and project is not None:
        raise click.UsageError("--open applies to the sample --run; with --project, start the printed server command.")


def _run_quickstart(
    *,
    sample_dir: Path,
    offline: bool,
    force: bool,
    gateway_policy: bool,
    gateway_mode: str,
    port: int,
    open_ui: bool = False,
) -> _Handoff:
    """Execute the onboarding end to end so the local cockpit is populated on first run."""
    inventory_path = sample_dir / "inventory.json"

    # 1. Sample stack -------------------------------------------------------
    if inventory_path.exists() and not force:
        click.echo(f"[1/3] Using existing sample stack at {sample_dir} (pass --force to rewrite)")
    else:
        try:
            written = write_first_run_sample(sample_dir, force=force)
        except FileExistsError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"[1/3] Wrote {len(written)} sample files to {sample_dir}")

    executable = _resolve_agent_bom()
    if executable is None:
        raise click.ClickException(
            "Could not locate the 'agent-bom' executable to run the scan. "
            f"Run it manually: {_sample_scan_command(sample_dir, offline=offline)}"
        )
    # --context-graph triggers persistence of the unified graph. Resolve both
    # database paths before launching the child process so the readback and the
    # printed control-plane command use the exact same configuration.
    scan_env = os.environ.copy()
    control_plane_db, graph_db = _resolve_quickstart_databases(scan_env)
    scan_env["AGENT_BOM_DB"] = str(control_plane_db)
    scan_env["AGENT_BOM_GRAPH_DB"] = str(graph_db)
    report_path = sample_dir / "agent-bom-report.json"
    scan_args = [
        executable,
        "agents",
        "--inventory",
        str(inventory_path),
        "-p",
        str(sample_dir),
        "--context-graph",
        # The sample is intentionally vulnerable. A severity verdict is still
        # useful completed evidence and must not abort policy/UI onboarding;
        # --exit-zero does not suppress incomplete, malicious, or policy exits.
        "--exit-zero",
        "-o",
        str(report_path),
    ]
    scan_args.extend(_sample_surface_args(sample_dir))
    if offline:
        # A fresh install has no local vulnerability database. Keep the
        # one-command onboarding deterministic and honest: inventory packages,
        # analyze/persist the graph, and leave package-CVE proof to the bundled
        # `scan --demo --offline` lane printed by the quickstart.
        scan_args.extend(["--offline", "--no-scan"])
        click.echo("[2/3] Offline first-run skips package-CVE lookup; run `agent-bom scan --demo --offline` for bundled CVE proof.")
    else:
        scan_args.append("--enrich")
    click.echo(f"[2/3] Scanning sample stack: {' '.join(scan_args[1:])}")
    scan_started_at = datetime.now(timezone.utc)
    result = subprocess.run(  # noqa: S603 - args built from validated inputs
        scan_args,
        check=False,
        env=scan_env,
        timeout=QUICKSTART_SCAN_TIMEOUT_SECONDS,
    )
    coverage = _partial_coverage(report_path) if result.returncode == PARTIAL_COVERAGE_EXIT_CODE else None
    if result.returncode != 0 and coverage is None:
        raise click.ClickException(f"Scan exited with status {result.returncode}. The cockpit graph may be incomplete.")
    graph_receipt = _read_back_scan(report_path, graph_db, control_plane_db, scan_started_at, partial=coverage is not None)
    click.echo(
        f"      Verified persisted graph: {graph_receipt['nodes']} nodes, "
        f"{graph_receipt['edges']} edges (scan {graph_receipt['scan_id'][:8]}…)"
    )

    # 3. Secure-by-default gateway policy ----------------------------------
    policy_path: Path | None = None
    if gateway_policy:
        policy_path = sample_dir / "gateway-baseline-policy.json"
        _write_gateway_baseline(policy_path, mode=gateway_mode)
        click.echo(f"[3/3] Seeded gateway baseline policy ({gateway_mode}) at {policy_path}")
    else:
        click.echo("[3/3] Skipped gateway baseline policy (--no-gateway-policy)")

    return _print_quickstart_handoff(
        report_path=report_path,
        offline=offline,
        graph_receipt=graph_receipt,
        control_plane_db=control_plane_db,
        graph_db=graph_db,
        port=port,
        policy_path=policy_path,
        gateway_mode=gateway_mode,
        open_ui=open_ui,
        coverage=coverage,
    )


def _read_back_scan(report_path: Path, graph_db: Path, control_plane_db: Path, started: datetime, *, partial: bool) -> _GraphReceipt:
    """Verify the persisted graph, then record the scan job; a partial scan is accepted only when ``partial``."""
    if not partial:
        receipt = _verify_persisted_graph(report_path=report_path, graph_db=graph_db, scan_started_at=started)
        _persist_completed_scan(report_path, control_plane_db, receipt["scan_id"], started)
        return receipt
    receipt = _verify_persisted_graph(report_path=report_path, graph_db=graph_db, scan_started_at=started, allow_partial=True)
    _persist_completed_scan(report_path, control_plane_db, receipt["scan_id"], started, allow_partial=True)
    return receipt


class _PartialCoverage(TypedDict):
    issues: list[str]
    stale_db_age_days: int | None
    stale_db: bool


def _partial_coverage(report_path: Path) -> _PartialCoverage | None:
    """Coverage gaps when the report proves a partial (not failed, not policy-blocked) scan; else None.

    Only ``scan_run.outcome == "partial"`` qualifies. Unreadable evidence never
    authorizes a handoff.
    """
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    scan_run = payload.get("scan_run") if isinstance(payload, dict) else None
    if not isinstance(scan_run, dict) or scan_run.get("outcome") != "partial":
        return None
    issues = [
        str(issue.get("message") or issue.get("code") or "").strip()
        for issue in scan_run.get("issues") or []
        if isinstance(issue, dict) and issue.get("affects_coverage", True) is not False
    ]
    freshness = payload.get("vuln_data_freshness")
    stale = isinstance(freshness, dict) and freshness.get("stale") is True
    age = freshness.get("age_days") if stale and isinstance(freshness, dict) else None
    return {
        "issues": [issue for issue in issues if issue],
        "stale_db": stale,
        "stale_db_age_days": age if isinstance(age, int) else None,
    }


def _print_partial_coverage(coverage: _PartialCoverage) -> None:
    click.echo("")
    click.echo(
        "Warning: scan coverage is incomplete (scan_run.outcome is partial). The graph was persisted and is usable; "
        f"quickstart ends with exit status {PARTIAL_COVERAGE_EXIT_CODE} so automation does not read this run as complete."
    )
    if coverage["stale_db"]:
        age = coverage["stale_db_age_days"]
        described = f"is {age} days old" if age is not None else "is missing or undated"
        click.echo(f"  The local vulnerability DB {described}. Refresh it, then rerun: agent-bom db update")
    for issue in coverage["issues"][:_MAX_COVERAGE_ISSUES_SHOWN]:
        click.echo(f"  - {issue}")
    hidden = len(coverage["issues"]) - _MAX_COVERAGE_ISSUES_SHOWN
    if hidden > 0:
        click.echo(f"  - … {hidden} more in scan_run.issues of the JSON report")


def _print_quickstart_handoff(
    *,
    report_path: Path,
    offline: bool,
    graph_receipt: _GraphReceipt,
    control_plane_db: Path,
    graph_db: Path,
    port: int,
    policy_path: Path | None,
    gateway_mode: str,
    open_ui: bool = False,
    coverage: _PartialCoverage | None = None,
) -> _Handoff:
    """Show evidence and next actions only after exact snapshot verification; returns where the graph lives."""
    # Handoff ---------------------------------------------------------------
    if coverage is None:
        click.echo("")
        click.echo("Onboarding complete. The completed scan and security graph were read back from the configured local databases.")
    else:
        _print_partial_coverage(coverage)
        click.echo("Partial onboarding: the scan and security graph were read back from the configured local databases.")
    click.echo("")
    click.echo("Sample evidence; this does not assess your environment.")
    click.echo(f"  JSON report: {report_path.resolve()}")
    if offline:
        click.echo("  Package-CVE lookup: skipped (offline inventory); zero CVEs is not a clean verdict.")
    else:
        click.echo("  Package-CVE lookup: requested; inspect scan_run and coverage_warnings in the JSON report.")
    click.echo("")
    graph_query = urlencode({"lens": "lineage", "scan": graph_receipt["scan_id"]})
    graph_url = f"http://127.0.0.1:{port}/security-graph?{graph_query}"
    click.echo("Open the graph for this scan: start the server, then open the graph URL:")
    click.echo(f"  {_control_plane_command(control_plane_db=control_plane_db, graph_db=graph_db, port=port)}")
    for line in local_auth_note_lines():
        click.echo(line)
    click.echo(f"  Security graph: {graph_url}")
    click.echo(f"  Dashboard:      http://127.0.0.1:{port}/")
    if not open_ui:
        click.echo("  Or rerun with --open to start the server and open the graph in your browser.")
    click.echo("")
    click.echo("Next, activate your own repository in the dashboard from its root (uses network advisory lookup):")
    click.echo("  agent-bom quickstart --project . --dry-run")
    click.echo("  agent-bom quickstart --project . --run")
    click.echo("  # retains the report and graph in a private evidence directory; project files stay read-only.")
    click.echo("  # add --offline to skip package-CVE lookup; this does not establish a clean verdict.")
    click.echo("  # review scan_run and coverage_warnings before interpreting finding counts.")
    if policy_path is not None:
        click.echo("")
        click.echo(f"Run the gateway baseline ({gateway_mode.lower()}):")
        click.echo(
            f"  agent-bom gateway serve --policy {shlex.quote(str(policy_path))} "
            f"--from-control-plane http://127.0.0.1:{port} --bind 127.0.0.1:8090"
        )
    return {
        "control_plane_db": control_plane_db,
        "graph_db": graph_db,
        "graph_url": graph_url,
        "exit_code": 0 if coverage is None else PARTIAL_COVERAGE_EXIT_CODE,
    }


def local_auth_note_lines() -> list[str]:
    """What actually authenticates the loopback dashboard started by the printed command."""
    return [
        "  # On a loopback bind, serve mints a new dev API key on every start and the browser signs in automatically;",
        "  # AGENT_BOM_NO_AUTH_ROLE=analyst gives that key and browser session the analyst role (scans, no admin).",
        "  # On a shared host use --api-key <key> or configure OIDC authentication instead.",
    ]


def _open_dashboard(handoff: _Handoff, *, port: int) -> None:
    """Start the local server on the verified databases and open this scan's graph once it listens."""
    if not _ui_handoff.ui_extra_available():
        raise click.ClickException(
            "--open needs the dashboard extra in this environment. Start it in one step instead:\n  "
            + _control_plane_command(control_plane_db=handoff["control_plane_db"], graph_db=handoff["graph_db"], port=port)
            + f"\n  then open {handoff['graph_url']}"
        )
    os.environ.setdefault("AGENT_BOM_NO_AUTH_ROLE", "analyst")
    if handoff["graph_db"] != handoff["control_plane_db"]:
        os.environ["AGENT_BOM_GRAPH_DB"] = str(handoff["graph_db"])
    from agent_bom.cli._server import serve_cmd

    click.echo("")
    click.echo(f"Starting the local server; opening {handoff['graph_url']} when it is ready (Ctrl+C stops it).")
    _ui_handoff.open_browser_when_ready(handoff["graph_url"], "127.0.0.1", port)
    click.get_current_context().invoke(serve_cmd, persist=str(handoff["control_plane_db"]), host="127.0.0.1", port=port)


def _resolve_quickstart_databases(environment: dict[str, str]) -> tuple[Path, Path]:
    """Resolve the child scan and printed control-plane database paths."""

    control_plane_db = _durable_sqlite_path(environment.get("AGENT_BOM_DB") or str(_durable_local_control_plane_db()))
    graph_db = _durable_sqlite_path(environment.get("AGENT_BOM_GRAPH_DB") or str(control_plane_db))
    return control_plane_db, graph_db


def _persist_completed_scan(report_path: Path, database: Path, scan_id: str, started: datetime, *, allow_partial: bool = False) -> None:
    """Populate the same completed-job evidence read by Overview and Findings.

    The graph was verified first. A failed job write leaves that evidence intact
    and aborts onboarding; completion is only reported after both readbacks.
    """
    from agent_bom.api.models import JobStatus, ScanJob, ScanRequest
    from agent_bom.cli._persisted_scan import open_local_job_store

    try:
        payload = load_report_document(json.loads(report_path.read_text(encoding="utf-8")))
        allowed = {"complete", "partial"} if allow_partial else {"complete"}
        if payload.get("scan_id") != scan_id or payload.get("scan_run", {}).get("outcome") not in allowed:
            raise ValueError("Completed report identity does not match graph")
        tenant = resolve_cli_tenant_id()
        database.parent.mkdir(parents=True, exist_ok=True)
        store = open_local_job_store(database)
        job = ScanJob(
            job_id=scan_id,
            tenant_id=tenant,
            request=ScanRequest(),
            triggered_by="quickstart",
            status=JobStatus.DONE,
            created_at=started.isoformat(),
            started_at=started.isoformat(),
            completed_at=datetime.now(timezone.utc).isoformat(),
            result=payload,
        )
        store.put_many_if_absent_atomic([job])
        retained = store.get(scan_id, tenant_id=tenant)
        if retained is None or retained.status != JobStatus.DONE or retained.result != payload:
            raise ValueError("Completed scan could not be read back")
    except Exception as exc:  # noqa: BLE001 - retain graph/report and fail onboarding on any persistence error
        raise click.ClickException(
            "Completed scan could not be verified in the control-plane database. The JSON report and graph are retained."
        ) from exc


def _durable_sqlite_path(value: str) -> Path:
    """Normalize one restart-safe local SQLite path for the quickstart."""

    raw = value.strip()
    if raw == ":memory:" or "://" in raw:
        raise click.ClickException(
            "agent-bom quickstart --run requires a durable local SQLite path in AGENT_BOM_DB and AGENT_BOM_GRAPH_DB."
        )
    return Path(raw).expanduser().resolve()


def _verify_persisted_graph(
    *,
    report_path: Path,
    graph_db: Path,
    scan_started_at: datetime,
    allow_partial: bool = False,
) -> _GraphReceipt:
    """Read back the exact scan snapshot before claiming onboarding success."""

    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise click.ClickException("Persisted graph could not be verified because the scan report is unavailable.") from exc

    scan_run = payload.get("scan_run")
    scan_id = str(payload.get("scan_id") or (scan_run.get("scan_id") if isinstance(scan_run, dict) else "") or "")
    outcome = str(scan_run.get("outcome") or "") if isinstance(scan_run, dict) else ""
    allowed = {"complete", "partial"} if allow_partial else {"complete"}
    if not scan_id or outcome not in allowed or not graph_db.is_file():
        raise click.ClickException("Persisted graph could not be verified in the configured graph database.")

    try:
        from agent_bom.db.graph_store import load_graph, open_graph_db

        with open_graph_db(graph_db) as connection:
            graph = load_graph(connection, tenant_id=resolve_cli_tenant_id(), scan_id=scan_id)
        created_at = datetime.fromisoformat(graph.created_at.replace("Z", "+00:00"))
    except Exception as exc:  # noqa: BLE001 - every storage/read/schema failure means verification failed
        raise click.ClickException("Persisted graph could not be verified in the configured graph database.") from exc

    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    # Graph timestamps are persisted at whole-second precision. Compare the
    # start boundary at that precision so a same-second scan is not stale.
    if graph.scan_id != scan_id or not graph.nodes or not graph.edges or created_at < scan_started_at.replace(microsecond=0):
        raise click.ClickException("Persisted graph could not be verified in the configured graph database.")
    return {"scan_id": scan_id, "nodes": len(graph.nodes), "edges": len(graph.edges)}


def _control_plane_command(*, control_plane_db: Path, graph_db: Path, port: int, local_analyst: bool = True) -> str:
    """Render a shell-safe command that opens the database just verified."""

    environment = []
    if state_home.state_dir().expanduser().resolve() != state_home.default_product_state_dir().resolve():
        environment.append(f"AGENT_BOM_STATE_DIR={shlex.quote(str(state_home.state_dir().expanduser().resolve()))}")
    if graph_db != control_plane_db:
        environment.append(f"AGENT_BOM_GRAPH_DB={shlex.quote(str(graph_db))}")
    if local_analyst:
        environment.append("AGENT_BOM_NO_AUTH_ROLE=analyst")
    persisted = (
        "~/.agent-bom/control-plane.db"
        if control_plane_db == (state_home.default_product_state_dir() / "control-plane.db").resolve()
        else shlex.quote(str(control_plane_db))
    )
    command = f"{' '.join(environment)} {_ui_handoff.ui_launcher()} serve --persist {persisted} --host 127.0.0.1 --port {port}".lstrip()
    return command


def _write_gateway_baseline(output_path: Path, *, mode: str) -> None:
    """Render the bundled secure-by-default gateway baseline policy to ``output_path``."""
    from agent_bom.gateway_policy_templates import (
        GatewayBaselineMode,
        render_gateway_baseline_policy,
    )

    rendered = render_gateway_baseline_policy(
        mode=cast(GatewayBaselineMode, mode.lower()),
        output_format="proxy",
        tenant_id="default",
    )
    output_path.write_text(json.dumps(rendered, indent=2) + "\n", encoding="utf-8")


def _resolve_agent_bom() -> str | None:
    """Resolve the ``agent-bom`` console script, preferring the active interpreter's bin."""
    script = "agent-bom.exe" if sys.platform == "win32" else "agent-bom"
    candidate = Path(sys.executable).with_name(script)
    if candidate.exists():
        return str(candidate)
    return shutil.which("agent-bom")


def _sample_surface_args(sample_dir: Path) -> list[str]:
    return ["--scan-prompts", "--agent-project", str(sample_dir), "--ai-inventory", str(sample_dir)]


def _sample_scan_command(sample_dir: Path, *, offline: bool) -> str:
    args = ["agent-bom", "scan", "--inventory", str(sample_dir / "inventory.json"), "-p", str(sample_dir)]
    args.extend(["--offline", "--no-scan"] if offline else ["--enrich"])
    return shlex.join([*args, *_sample_surface_args(sample_dir)])
