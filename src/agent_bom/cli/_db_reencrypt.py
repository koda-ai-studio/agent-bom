"""``agent-bom db reencrypt-secrets`` — rebind every stored secret to its tenant and record under the primary key."""

from __future__ import annotations

import json
import sys
from typing import Any

import click

from agent_bom.api.stored_secrets.runner import (
    DEFAULT_BATCH_SIZE,
    MAX_BATCH_SIZE,
    PENDING_STATES,
    SECRET_KINDS,
    ReencryptUnavailableError,
    run_reencrypt,
)

_COLUMNS = ("scanned", "current", "stale_key", "unbound", "legacy", "plaintext", "rewritten", "conflicts", "failed")


@click.command("reencrypt-secrets")
@click.option("--dry-run", is_flag=True, help="Count rows per secret type and form; change nothing.")
@click.option(
    "--batch-size",
    type=click.IntRange(1, MAX_BATCH_SIZE),
    default=DEFAULT_BATCH_SIZE,
    show_default=True,
    help="Rows read and committed per transaction.",
)
@click.option("--type", "kinds", multiple=True, type=click.Choice(SECRET_KINDS), help="Limit to one secret type. Repeatable.")
@click.option("--tenant", "tenant_ids", multiple=True, help="Limit to one tenant id. Repeatable. Default: every tenant.")
@click.option(
    "--db",
    "db_path",
    default=None,
    metavar="PATH",
    help="SQLite control-plane database. Default: Postgres when AGENT_BOM_POSTGRES_URL is set, else the durable SQLite path.",
)
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table", show_default=True)
def db_reencrypt_secrets_cmd(
    dry_run: bool,
    batch_size: int,
    kinds: tuple[str, ...],
    tenant_ids: tuple[str, ...],
    db_path: str | None,
    output_format: str,
) -> None:
    """Rewrite legacy and unbound stored secrets as bound v2 under the primary key.

    Run after upgrading and after adding a new primary AGENT_BOM_CONNECTIONS_KEY.
    Idempotent and resumable: a rerun skips rows already current. Exits 1 when
    any row cannot be decrypted (the row is reported by type and id and left
    unchanged). Secret values are never printed.
    """
    try:
        payload = run_reencrypt(
            db_path=db_path,
            dry_run=dry_run,
            batch_size=batch_size,
            kinds=list(kinds) or None,
            tenant_ids=list(tenant_ids) or None,
        )
    except ReencryptUnavailableError as exc:
        raise click.ClickException(str(exc)) from None
    if output_format == "json":
        click.echo(json.dumps(payload, indent=2))
    else:
        _echo_table(payload)
    if not payload["ok"]:
        sys.exit(1)


def _echo_table(payload: dict[str, Any]) -> None:
    mode = "dry run" if payload["dry_run"] else "applied"
    click.echo(f"Stored-secret re-encryption ({payload['backend']}, {mode})")
    click.echo("  " + "type".ljust(24) + "".join(column.rjust(11) for column in _COLUMNS))
    for kind, counts in payload["types"].items():
        if not counts["present"]:
            click.echo("  " + kind.ljust(24) + "  (table not present)")
            continue
        click.echo("  " + kind.ljust(24) + "".join(str(counts[column]).rjust(11) for column in _COLUMNS))
    for failure in payload["failures"]:
        click.echo(f"  FAILED {failure['type']} tenant={failure['tenant_id']} id={failure['record_id']} ({failure['reason']})", err=True)
    if payload["dry_run"]:
        pending = sum(payload["totals"][key] for key in PENDING_STATES)
        click.echo(f"  {pending} row(s) would be rewritten. Rerun without --dry-run to apply.")
