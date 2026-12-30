"""The short "top risks" and "top fixes" blocks that end a scan whose report went to a file.

A console scan already prints the full remediation plan. When the report is
written to a file (the documented first run writes HTML), the terminal would
otherwise end at the file path, so the first result has no visible action.
Top risks name the highest non-CVE findings (exposed secrets, what an agent
can reach); top fixes follow the remediation plan's own ranking. Nothing is
re-scored here.
"""

from __future__ import annotations

from typing import Any

from rich.markup import escape

from agent_bom.finding import Finding, FindingType
from agent_bom.models import AIBOMReport
from agent_bom.output.console_remediation import build_remediation_plan
from agent_bom.output.finding_views import cve_findings, severity_value
from agent_bom.output.next_steps import graph_dashboard_command
from agent_bom.security import sanitize_sensitive_payload, sanitize_text

TOP_FIX_LIMIT = 3
TOP_RISK_LIMIT = 3
_RISK_SEVERITY_RANK = {"critical": 0, "high": 1}
_FIX_MAX_CHARS = 160


def _top_risks(report: AIBOMReport) -> list[Finding]:
    risks = [
        finding
        for finding in report.to_findings()
        if finding.finding_type is not FindingType.CVE and not finding.suppressed and severity_value(finding) in _RISK_SEVERITY_RANK
    ]
    ranked = sorted(risks, key=lambda f: (_RISK_SEVERITY_RANK[severity_value(f)], -(f.risk_score or 0.0), f.title))
    # Lead with the top finding of each kind, so three exposed secrets do not hide the path an agent can take.
    seen: set[str] = set()
    leaders: list[Finding] = []
    for finding in ranked:
        kind = f"{finding.finding_type.value}:{(finding.evidence or {}).get('category', '')}"
        if kind not in seen:
            seen.add(kind)
            leaders.append(finding)
    chosen = {id(finding) for finding in leaders}
    return leaders + [finding for finding in ranked if id(finding) not in chosen]


def _first_sentence(text: str) -> str:
    head = text.strip().split(". ", 1)[0].rstrip(".")
    if len(head) > _FIX_MAX_CHARS:
        head = head[: _FIX_MAX_CHARS - 1].rstrip() + "…"
    return f"{head}."


def _risk_headline(finding: Finding) -> str:
    title = sanitize_text(finding.title, max_len=200)
    agents = [sanitize_text(agent, max_len=60) for agent in finding.affected_agents or []]
    named = [agent for agent in agents if agent and agent not in title]
    suffix = f" (agents: {', '.join(named[:3])}{', …' if len(named) > 3 else ''})" if named else ""
    return f"{severity_value(finding).upper()} {title}{suffix}"


def top_risk_lines(report: AIBOMReport, *, limit: int = TOP_RISK_LIMIT) -> list[str]:
    """Plain lines for the highest non-CVE risks; empty when none is high or critical."""
    risks = _top_risks(report)
    if not risks:
        return []
    shown = risks[:limit]
    lines = [f"Top risks ({len(shown)} of {len(risks)} high or critical non-CVE findings):"]
    printed: set[str] = set()
    for index, finding in enumerate(shown, 1):
        lines.append(f"{index}. {_risk_headline(finding)}")
        if finding.remediation_guidance:
            fix = f"   Fix: {_first_sentence(sanitize_text(finding.remediation_guidance, max_len=1000))}"
            if fix not in printed:
                printed.add(fix)
                lines.append(fix)
    return lines


def _actionable(report: AIBOMReport) -> list[dict[str, Any]]:
    findings = cve_findings(report)
    if not findings:
        return []
    plan = sanitize_sensitive_payload(build_remediation_plan(findings), max_str_len=10_000)
    if not isinstance(plan, list):
        return []
    removals = [item for item in plan if item.get("is_malicious")]
    upgrades = [item for item in plan if item.get("fix") and not item.get("is_malicious")]
    return removals + upgrades


def _headline(item: dict[str, Any]) -> str:
    count = len(item.get("vulns") or [])
    advisories = f"{count} {'advisory' if count == 1 else 'advisories'}"
    if item.get("is_malicious"):
        verb = "Confirm or remove" if item.get("suspected") else "Remove"
        return f"{verb} {item['package']} ({item.get('reason') or 'known malicious package'}; {advisories})"
    reason = f": {item['priority_reason']}" if item.get("priority_reason") else ""
    worst = _worst_severity(item)
    return f"Upgrade {item['package']} {item['current']} → {item['fix']} (clears {advisories}{worst}; {item['priority']}{reason})"


def _worst_severity(item: dict[str, Any]) -> str:
    # The plan is sanitized to plain values, so the Severity enum arrives as "Severity.HIGH".
    raw = getattr(item.get("max_severity"), "value", item.get("max_severity"))
    label = str(raw or "").rsplit(".", 1)[-1].upper()
    return f", worst {label}" if label and label not in {"NONE", "UNKNOWN"} else ""


def top_fix_lines(report: AIBOMReport, *, limit: int = TOP_FIX_LIMIT) -> list[str]:
    """Plain lines for the highest-ranked fixes; empty when nothing has a fix."""
    actionable = _actionable(report)
    if not actionable:
        return []
    shown = actionable[:limit]
    lines = [f"Top fixes ({len(shown)} of {len(actionable)} actionable):"]
    for index, item in enumerate(shown, 1):
        lines.append(f"{index}. {_headline(item)}")
        if item.get("command"):
            lines.append(f"   {item['command']}")
    return lines


def _print_block(con: Any, lines: list[str]) -> None:
    if not lines:
        return
    con.print()
    con.print(f"  [bold]{escape(lines[0])}[/bold]")
    for line in lines[1:]:
        con.print(f"    {escape(line)}", soft_wrap=True)


def print_top_fixes(con: Any, report: AIBOMReport, *, report_path: str, scan_target: str) -> None:
    """Print the top risks, top fixes and one next step after a report is written to a file."""
    risks = top_risk_lines(report)
    fixes = top_fix_lines(report)
    if not risks and not fixes:
        return
    _print_block(con, risks)
    _print_block(con, fixes)
    remediate = " ".join(part for part in ("agent-bom scan", scan_target, "--remediate remediation.md") if part)
    con.print(
        f"  [green]→[/green] Next: open {escape(report_path)} for the full report, or run [bold]{escape(remediate)}[/bold] for every fix.",
        soft_wrap=True,
    )
    con.print(
        f"  [green]→[/green] See the security graph in the local dashboard: [bold]{escape(graph_dashboard_command(scan_target))}[/bold]",
        soft_wrap=True,
    )
