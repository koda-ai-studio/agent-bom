"""CLI commands for findings and triage workflows."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeVar

import click

from agent_bom import client as api_client
from agent_bom.cbom.families import CRYPTO_FAMILIES, CRYPTO_FINDING_CLASSES
from agent_bom.client import AgentBomApiError, JsonObject
from agent_bom.core.settings import env_opt, env_str
from agent_bom.evidence.finding_lanes import FINDING_LANES

_RequestResult = TypeVar("_RequestResult")


def _make_client(api_url: str | None, api_key: str | None, bearer_token: str | None, tenant_id: str | None) -> api_client.AgentBomClient:
    base_url = api_url or env_str("AGENT_BOM_API_URL", "http://127.0.0.1:8422")
    resolved_api_key = api_key or env_opt("AGENT_BOM_API_KEY")
    resolved_bearer_token = bearer_token or env_opt("AGENT_BOM_API_TOKEN")
    resolved_tenant_id = tenant_id or env_opt("AGENT_BOM_TENANT_ID")
    return api_client.AgentBomClient(
        base_url=base_url,
        api_key=resolved_api_key,
        bearer_token=resolved_bearer_token,
        tenant_id=resolved_tenant_id,
    )


def _common_api_options(fn: Any) -> Any:
    fn = click.option("--tenant", "tenant_id", envvar="AGENT_BOM_TENANT_ID", help="Tenant id for the request.")(fn)
    fn = click.option("--bearer-token", envvar="AGENT_BOM_API_TOKEN", help="Bearer token for the API.")(fn)
    fn = click.option("--api-key", envvar="AGENT_BOM_API_KEY", help="API key for the API.")(fn)
    fn = click.option("--api-url", envvar="AGENT_BOM_API_URL", help="agent-bom API base URL.")(fn)
    return fn


def _emit_json(payload: JsonObject, *, output: Path | None = None) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if output is not None:
        output.write_text(rendered + "\n", encoding="utf-8")
        click.echo(f"Wrote {output}")
        return
    click.echo(rendered)


def _string(value: object) -> str:
    if value is None:
        return ""
    return str(value)


def _finding_id(row: Mapping[str, object]) -> str:
    for key in ("finding_id", "id", "vulnerability_id", "cve", "advisory_id"):
        value = row.get(key)
        if value:
            return str(value)
    return "-"


def _package_name(row: Mapping[str, object]) -> str:
    value = row.get("package") or row.get("package_name") or row.get("component")
    if isinstance(value, dict):
        return _string(value.get("name") or value.get("purl"))
    return _string(value)


def _owner(row: Mapping[str, object]) -> str:
    # Presentation layer: the data carries None for an unassigned finding
    # (honest absence in the API/exports); the CLI table renders it "Unassigned".
    from agent_bom.graph.sla import finding_owner

    return finding_owner(row.get("owner")) or "Unassigned"


def _print_findings_table(payload: JsonObject) -> None:
    rows = payload.get("findings")
    if not isinstance(rows, list):
        rows = []
    click.echo(
        "id\tseverity\tstatus\towner\tpackage\tfirst_seen\tlast_seen\tsla_due_at\ttitle\tresolved_at\treopened_at\tresolution_reason\tstale"
        "\tobservation_status"
    )
    for item in rows:
        if not isinstance(item, dict):
            continue
        click.echo(
            "\t".join(
                [
                    _finding_id(item),
                    _string(item.get("severity")),
                    _string(item.get("status")),
                    _owner(item),
                    _package_name(item),
                    _string(item.get("first_seen")),
                    _string(item.get("last_seen")),
                    _string(item.get("sla_due_at")),
                    _string(item.get("title") or item.get("summary") or item.get("message")),
                    _string(item.get("resolved_at")),
                    _string(item.get("reopened_at")),
                    _string(item.get("resolution_reason")),
                    "stale" if item.get("stale") else "",
                    _string(item.get("observation_status")) or "unavailable",
                ]
            )
        )


def _print_triage_table(payload: JsonObject) -> None:
    rows = payload.get("triage")
    if not isinstance(rows, list):
        rows = []
    click.echo("id\tvulnerability\tpackage\tstate\tdecision\tassignee")
    for item in rows:
        if not isinstance(item, dict):
            continue
        click.echo(
            "\t".join(
                [
                    _string(item.get("id") or item.get("triage_id")),
                    _string(item.get("vulnerability_id")),
                    _string(item.get("package")),
                    _string(item.get("queue_state")),
                    _string(item.get("decision")),
                    _string(item.get("assignee")),
                ]
            )
        )


def _run_request(client: api_client.AgentBomClient, callback: Callable[[api_client.AgentBomClient], _RequestResult]) -> _RequestResult:
    import httpx

    with contextlib.closing(client):
        try:
            return callback(client)
        except httpx.RequestError as exc:
            # No server listening (or unreachable): give the same friendly
            # guidance the `fleet` commands print instead of dumping a raw
            # "[Errno 61] Connection refused" traceback.
            raise click.ClickException(
                f"Could not reach the agent-bom API server at {client.base_url}. "
                "This command requires the API server. Start it with:\n"
                "  agent-bom api"
            ) from exc
        except AgentBomApiError as exc:
            raise click.ClickException(f"API request failed with {exc.status_code}: {exc.body[:500]}") from exc
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc


@click.group(name="findings")
def findings_cmd() -> None:
    """Inspect and triage normalized findings from the control plane."""


@findings_cmd.command("push")
@click.argument("input_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--source", default="external_scan", show_default=True, help="Source label stored on ingested findings.")
@click.option(
    "--reconcile",
    "reconcile_absent",
    is_flag=True,
    help="This file is a complete scan: resolve this source's open findings absent from it, on the assets it covers.",
)
@click.option(
    "--reconcile-scope",
    type=click.Choice(["assets", "source"]),
    default="assets",
    show_default=True,
    help="assets limits --reconcile to scanned assets; source asserts the file covers everything from --source.",
)
@click.option(
    "--scanned-asset", "scanned_assets", multiple=True, help="Asset identifier the scan covered, even with no findings. Repeatable."
)
@click.option("--observed-at", help="ISO-8601 observation timestamp for the batch.")
@click.option("--idempotency-key", help="Optional Idempotency-Key header for safe retries.")
@click.option("--format", "output_format", type=click.Choice(["json"]), default="json", show_default=True)
@_common_api_options
def push_findings_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    input_path: Path,
    source: str,
    reconcile_absent: bool,
    reconcile_scope: str,
    scanned_assets: tuple[str, ...],
    observed_at: str | None,
    idempotency_key: str | None,
    output_format: str,
) -> None:
    """Push normalized findings or external scanner JSON to the control plane."""

    from agent_bom.findings_push import load_push_findings_file

    findings = load_push_findings_file(input_path, source=source)
    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(
        client,
        lambda api: api.ingest_findings(
            findings,
            source=source,
            observed_at=observed_at,
            reconcile_absent=reconcile_absent,
            reconcile_options={"reconcile_scope": reconcile_scope, "scanned_assets": list(scanned_assets)} if reconcile_absent else None,
            idempotency_key=idempotency_key,
        ),
    )
    if output_format == "json":
        _emit_json(payload)


@findings_cmd.command("list")
@click.option("--severity", help="Filter findings by severity.")
@click.option("--scan-id", help="Restrict results to one persisted scan id.")
@click.option("--query", help="Search canonical finding identity and structural fields.")
@click.option("--domain", help="Security lens filter (cspm, vuln, aspm, dspm, aispm).")
@click.option("--provider", help="Provider scope, for example aws, azure, gcp, or snowflake.")
@click.option("--account", help="Normalized account scope, for example aws:111111111111.")
@click.option("--environment", help="Environment scope, for example prod or staging.")
@click.option(
    "--finding-class",
    type=click.Choice(["vulnerability", "misconfiguration", "secret", "identity", "unclassified"]),
    help="Canonical finding class.",
)
@click.option(
    "--status",
    type=click.Choice(["open", "stale", "resolved", "all"]),
    help="Lifecycle status scope; stale is open findings whose asset was not re-checked recently.",
)
@click.option("--kev", is_flag=True, default=None, help="Return only CISA KEV findings.")
@click.option(
    "--fix", type=click.Choice(["available", "none"]), help="Only findings with a recorded fix (available) or without one (none)."
)
@click.option("--lane", type=click.Choice(FINDING_LANES), help="Finding lane, as the dashboard tabs (for example crypto or iac).")
@click.option("--crypto-class", type=click.Choice(CRYPTO_FINDING_CLASSES), help="Crypto lane: quantum-readiness class.")
@click.option("--crypto-family", type=click.Choice(CRYPTO_FAMILIES), help="Crypto lane: algorithm family.")
@click.option("--window-days", type=click.IntRange(min=0, max=3650), help="Current-state lookback; 0 means all retained history.")
@click.option("--framework", help="Compliance framework drill-through (e.g. soc2, nist-csf).")
@click.option("--control", help="Framework control code; narrows within --framework (e.g. CC6.1).")
@click.option("--sort", default="effective_reach", show_default=True, help="Sort field used by the API.")
@click.option("--limit", default=500, show_default=True, type=click.IntRange(min=1, max=1000), help="Maximum rows to return.")
@click.option("--offset", default=0, show_default=True, type=click.IntRange(min=0), help="Rows to skip.")
@click.option("--cursor", help="Keyset cursor returned by the prior page.")
@click.option(
    "--include-controls",
    is_flag=True,
    default=False,
    help="Return full per-finding compliance control mappings (rows otherwise carry controls_count).",
)
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table", show_default=True)
@_common_api_options
def list_findings_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    severity: str | None,
    scan_id: str | None,
    query: str | None,
    domain: str | None,
    provider: str | None,
    account: str | None,
    environment: str | None,
    finding_class: str | None,
    status: str | None,
    kev: bool | None,
    fix: str | None,
    lane: str | None,
    crypto_class: str | None,
    crypto_family: str | None,
    window_days: int | None,
    framework: str | None,
    control: str | None,
    sort: str,
    limit: int,
    offset: int,
    cursor: str | None,
    include_controls: bool,
    output_format: str,
) -> None:
    """List findings with the same filters as the REST API."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    filters: dict[str, Any] = {
        "severity": severity,
        "sort": sort,
        "limit": limit,
        "offset": offset,
        "framework": framework,
        "control": control,
    }
    optional_filters = {
        "scan_id": scan_id,
        "query": query,
        "domain": domain,
        "provider": provider,
        "account": account,
        "environment": environment,
        "finding_class": finding_class,
        "status": status,
        "kev": kev,
        "fix": fix,
        "lane": lane,
        "crypto_class": crypto_class,
        "crypto_family": crypto_family,
        "window_days": window_days,
        "cursor": cursor,
    }
    filters.update({key: value for key, value in optional_filters.items() if value is not None})
    if include_controls:
        filters["include_controls"] = True
    payload = _run_request(client, lambda api: api.list_findings(**filters))
    if output_format == "json":
        _emit_json(payload)
    else:
        _print_findings_table(payload)


@findings_cmd.group("triage")
def triage_group() -> None:
    """Manage finding triage decisions and OpenVEX export."""


@findings_cmd.command("affected")
@click.argument("query")
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table", show_default=True)
@_common_api_options
def affected_cmd(
    api_url: str | None, api_key: str | None, bearer_token: str | None, tenant_id: str | None, query: str, output_format: str
) -> None:
    """Am I affected? QUERY is an advisory id (CVE-2024-3094, GHSA-...) or a package as name or name@version."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(client, lambda api: api.affected(query))
    if output_format == "json":
        _emit_json(payload)
        return
    click.echo(_affected_summary(payload))


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _affected_summary(payload: JsonObject) -> str:
    """Verdict first, then the window, the counts, the first assets and what they reach."""
    body = _obj(payload)
    findings, exposure, reach = (_obj(body.get(key)) for key in ("findings", "exposure", "reach"))
    verdict = {
        "affected": "AFFECTED",
        "previously_affected": "Previously affected",
        "not_found": "No match found",
        "possibly_affected": "Possibly affected",
    }
    lines = [f"{verdict.get(str(body.get('verdict')), body.get('verdict'))}: {_obj(body.get('query')).get('raw')}"]
    if body.get("verdict") == "not_found":
        return "\n".join(
            filter(
                None,
                [*lines, "No match in the available evidence; this does not prove the estate is unaffected.", str(reach.get("note") or "")],
            )
        )
    lines.append(f"Exposure: first seen {exposure.get('first_seen') or 'unknown'}, last seen {exposure.get('last_seen') or 'unknown'}")
    lines.append(
        f"Findings: {findings.get('total')} ({findings.get('open')} open, {findings.get('resolved')} resolved) · "
        f"KEV: {'yes' if findings.get('kev') else 'no'} · fix available: {findings.get('fix_available')} · no fix: {findings.get('no_fix')}"
    )
    raw_assets = body.get("assets")
    assets: list[Any] = raw_assets if isinstance(raw_assets, list) else []
    for asset in map(_obj, assets[:10]):
        lines.append(f"  - {asset.get('name')} {asset.get('version') or ''} [{asset.get('status')}] {asset.get('advisory') or ''}".rstrip())
    by_kind = _obj(reach.get("by_kind"))
    if by_kind:
        lines.append(
            "Outbound reach (listed): " + ", ".join(f"{count} {kind.replace('_', ' ')}" for kind, count in sorted(by_kind.items()))
        )
    if reach.get("note"):
        lines.append(str(reach["note"]))
    return "\n".join(lines)


@triage_group.command("list")
@click.option("--queue-state", help="Filter by triage queue state.")
@click.option("--decision", help="Filter by triage decision.")
@click.option("--limit", default=1000, show_default=True, type=click.IntRange(min=1, max=1000), help="Maximum rows to return.")
@click.option("--offset", default=0, show_default=True, type=click.IntRange(min=0), help="Rows to skip.")
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table", show_default=True)
@_common_api_options
def list_triage_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    queue_state: str | None,
    decision: str | None,
    limit: int,
    offset: int,
    output_format: str,
) -> None:
    """List finding triage queue items."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(
        client,
        lambda api: api.list_finding_triage(queue_state=queue_state, decision=decision, limit=limit, offset=offset),
    )
    if output_format == "json":
        _emit_json(payload)
    else:
        _print_triage_table(payload)


@triage_group.command("create")
@click.argument("vulnerability_id")
@click.option("--package", "package_name", default="*", show_default=True, help="Affected package or product.")
@click.option("--server-name", default="", help="MCP server or asset scope for the item.")
@click.option("--assignee", default="", help="User or team assigned to review the item.")
@click.option("--queue-state", default="open", show_default=True, help="Initial queue state.")
@click.option("--decision", default="under_investigation", show_default=True, help="Initial decision.")
@click.option("--justification", help="OpenVEX justification when applicable.")
@click.option("--reason", "decision_reason", default="", help="Human-readable decision reason.")
@click.option("--expires-at", default="", help="Optional ISO-8601 expiry timestamp.")
@click.option("--format", "output_format", type=click.Choice(["json"]), default="json", show_default=True)
@_common_api_options
def create_triage_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    vulnerability_id: str,
    package_name: str,
    server_name: str,
    assignee: str,
    queue_state: str,
    decision: str,
    justification: str | None,
    decision_reason: str,
    expires_at: str,
    output_format: str,
) -> None:
    """Create a finding triage queue item."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(
        client,
        lambda api: api.create_finding_triage(
            vulnerability_id,
            package=package_name,
            server_name=server_name,
            assignee=assignee,
            queue_state=queue_state,
            decision=decision,
            justification=justification,
            decision_reason=decision_reason,
            expires_at=expires_at,
        ),
    )
    if output_format == "json":
        _emit_json(payload)


@triage_group.command("decide")
@click.argument("triage_id")
@click.option("--decision", required=True, help="Final triage decision.")
@click.option("--justification", help="OpenVEX justification when applicable.")
@click.option("--reason", "decision_reason", default="", help="Human-readable decision reason.")
@click.option("--assignee", help="Reviewer recorded on the decision.")
@click.option("--expires-at", help="Optional ISO-8601 expiry timestamp.")
@click.option("--format", "output_format", type=click.Choice(["json"]), default="json", show_default=True)
@_common_api_options
def decide_triage_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    triage_id: str,
    decision: str,
    justification: str | None,
    decision_reason: str,
    assignee: str | None,
    expires_at: str | None,
    output_format: str,
) -> None:
    """Record a decision for a finding triage queue item."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(
        client,
        lambda api: api.update_finding_triage_decision(
            triage_id,
            decision=decision,
            justification=justification,
            decision_reason=decision_reason,
            assignee=assignee,
            expires_at=expires_at,
        ),
    )
    if output_format == "json":
        _emit_json(payload)


@triage_group.command("export-vex")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path), help="Write the signed OpenVEX envelope to a file.")
@click.option("--format", "output_format", type=click.Choice(["json"]), default="json", show_default=True)
@_common_api_options
def export_triage_vex_cmd(
    api_url: str | None,
    api_key: str | None,
    bearer_token: str | None,
    tenant_id: str | None,
    output: Path | None,
    output_format: str,
) -> None:
    """Export signed OpenVEX for eligible not_affected decisions."""

    client = _make_client(api_url, api_key, bearer_token, tenant_id)
    payload = _run_request(client, lambda api: api.export_finding_triage_vex())
    if output_format == "json":
        _emit_json(payload, output=output)


__all__ = ["findings_cmd"]
