"""Console output for coverage warnings that are not vulnerability-data gaps."""

from __future__ import annotations

from collections import Counter

from rich.markup import escape
from rich.panel import Panel

from agent_bom.coverage import is_graph_analysis_gap, is_scan_input_gap, is_scan_note


def print_graph_coverage_gaps(console, warnings: list) -> list:  # noqa: ANN001
    """Print graph-evaluator gaps in their own panel; return the other warnings.

    Graph gaps are not vulnerability-data gaps, so they must not render with the
    package/advisory wording of the vulnerability coverage panel.
    """
    gaps = [w for w in warnings if is_graph_analysis_gap(w)]
    if gaps:
        body = "\n".join(
            f"[bold yellow]⚠ {escape(str(w.get('ecosystem', 'graph')))}[/bold yellow] — {escape(str(w.get('detail', '')))}" for w in gaps
        )
        body += "\n\n[dim]A graph evaluator stopped at a safety bound; graph-derived findings may UNDER-report.[/dim]"
        console.print(Panel.fit(body, title="[bold red]Incomplete graph analysis[/bold red]", border_style="red"))
    return [w for w in warnings if not is_graph_analysis_gap(w)]


def print_scan_notes(console, warnings: list) -> list:  # noqa: ANN001
    """Print informational scan-run notes; return the remaining (gap) warnings."""
    notes = [w for w in warnings if is_scan_note(w)]
    for note in notes:
        console.print(f"[dim]ℹ {escape(str(note.get('detail', '')))}[/dim]")
    return [w for w in warnings if not is_scan_note(w)]


def scan_input_gap_line(warnings: list) -> str | None:
    """One console line counting skipped inputs by reason, or None when nothing was skipped."""
    reasons = Counter(str(w.get("reason") or "unknown") for w in warnings if is_scan_input_gap(w))
    if not reasons:
        return None
    by_reason = ", ".join(f"{count} {escape(reason)}" for reason, count in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])))
    return f"  [yellow]⚠[/yellow] {sum(reasons.values())} input(s) not scanned ({by_reason}); see coverage_warnings in the -f json report"


def print_scan_input_gaps(console, warnings: list) -> list:  # noqa: ANN001
    """Print the skipped-input roll-up line; return the other warnings."""
    if line := scan_input_gap_line(warnings):
        console.print(line)
    return [w for w in warnings if not is_scan_input_gap(w)]
