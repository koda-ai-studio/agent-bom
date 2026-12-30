"""Compact, evidence-aware console comparison summary."""

from __future__ import annotations

from agent_bom import history
from agent_bom.security import sanitize_text


def diff_summary_parts(diff: dict) -> list[str]:
    summary = diff["summary"]
    parts = []
    comparison = diff.get("comparison", {})
    if comparison.get("status") == "unavailable":
        parts.append(f"[yellow]Comparison unverified: {comparison.get('reason', 'missing evidence')}[/yellow]")
    if summary.get("unverified_absences"):
        parts.append(f"[yellow]{summary['unverified_absences']} absent; resolution unverified[/yellow]")
    if summary["new_findings"]:
        parts.append(f"[red bold]+{summary['new_findings']} new[/red bold]")
    if summary["resolved_findings"]:
        parts.append(f"[green bold]-{summary['resolved_findings']} resolved[/green bold]")
    if summary["unchanged_findings"]:
        parts.append(f"[dim]{summary['unchanged_findings']} unchanged[/dim]")
    if summary["new_packages"]:
        parts.append(f"[yellow]{summary['new_packages']} new package(s)[/yellow]")
    if summary["removed_packages"]:
        parts.append(f"[dim]{summary['removed_packages']} removed package(s)[/dim]")
    inventory_diff = diff.get("inventory_diff", {})
    inv_summary = inventory_diff.get("summary", {}) if isinstance(inventory_diff, dict) else {}
    for key, label, style in (
        ("new_servers", "new server(s)", "cyan"),
        ("removed_servers", "removed server(s)", "dim"),
        ("changed_servers", "changed server fingerprint(s)", "magenta"),
        ("changed_tools", "changed tool(s)", "magenta"),
        ("changed_resources", "changed resource(s)", "magenta"),
        ("new_tools", "new tool(s)", "cyan"),
        ("new_resources", "new resource(s)", "cyan"),
        ("new_relationships", "new relationship(s)", "cyan"),
        ("removed_relationships", "removed relationship(s)", "dim"),
    ):
        if inv_summary.get(key):
            parts.append(f"[{style}]{inv_summary[key]} {label}[/{style}]")
    return parts


def relationship_labels(report: dict) -> dict[str, str]:
    """Use entity names for display without replacing stable IDs in exported diffs."""

    snapshot = history._get_inventory_snapshot(report)
    return {
        str(item["id"]): str(item["name"])
        for group in ("agents", "servers", "tools", "packages", "resources", "prompts")
        for item in snapshot.get(group, [])
        if isinstance(item, dict) and item.get("id") and item.get("name")
    }


def relationship_line(row: dict, labels: dict[str, str]) -> str:

    source, target = str(row.get("from", "")), str(row.get("to", ""))
    return sanitize_text(f"{labels.get(source, source)} -[{row.get('type')}]-> {labels.get(target, target)}", max_len=240)
