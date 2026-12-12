"""Fresh advisory lookup receipts for baseline versions, not installed state."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any

from agent_bom.history import load_report

logger = logging.getLogger(__name__)


def query_baseline_versions(versions: list[tuple[str, str, str]], console: Any) -> tuple[list, dict, bool]:
    from agent_bom import scanners
    from agent_bom.models import Package
    from agent_bom.scan_cache import ScanCache
    from agent_bom.scanners.package_matching import _osv_ecosystems_for_package
    from agent_bom.scanners.state import capture_coverage_warnings, peek_scan_performance, peek_scan_warnings

    packages = [Package(name=name, version=version, ecosystem=ecosystem) for ecosystem, name, version in versions]
    eligible = [pkg for pkg in packages if pkg.version not in ("unknown", "latest") and _osv_ecosystems_for_package(pkg)]
    if len(eligible) != len(packages):
        console.print("[yellow]Some baseline package versions cannot be queried; coverage is incomplete.[/yellow]")
    try:
        ScanCache().evict_many(versions)
    except Exception:
        console.print("[yellow]Cannot clear cached lookups; fresh advisory evidence is unavailable.[/yellow]")
        return packages, {}, False

    before = peek_scan_performance()
    previous_warnings = set(peek_scan_warnings())
    with capture_coverage_warnings() as coverage:
        try:
            results = asyncio.run(scanners.query_osv_batch(eligible)) if eligible else {}
        except Exception:
            console.print("[yellow]Advisory query failed; absence cannot be verified.[/yellow]")
            return packages, {}, False
    after = peek_scan_performance()
    skipped = any(
        after.get(key, 0) > before.get(key, 0)
        for key in ("osv_lookup_errors", "offline_skips", "skipped_unresolvable_versions", "skipped_non_osv_ecosystems")
    )
    complete = len(eligible) == len(packages) and not coverage and not skipped and not (set(peek_scan_warnings()) - previous_warnings)
    if not isinstance(results, dict) or any(not isinstance(value, list) for value in results.values()):
        return packages, {}, False
    return packages, results, complete


def write_recheck_outputs(receipt: dict, output: str | None, md: str | None, console: Any) -> None:
    if output:
        Path(output).write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        console.print(f"\nAdvisory recheck report: {output}", soft_wrap=True)
    if not md:
        return
    lines = [
        "# Advisory Recheck Report\n\n",
        "Rechecks baseline package versions. Installed state was not inspected; remediation is not verified.\n\n",
        f"**Outcome:** {receipt['scan_outcome']}\n\n",
    ]
    for key, title in (
        ("no_longer_reported", "No longer reported"),
        ("unverified", "Unverified"),
        ("remaining", "Still reported"),
        ("newly_found", "Newly reported"),
    ):
        rows = receipt[key]
        lines.append(f"## {title} ({len(rows)})\n\n")
        for row in rows:
            lines.append(f"- `{row['id']}` — {row['package']} ({row['ecosystem']})\n")
        lines.append("\n")
    Path(md).write_text("".join(lines), encoding="utf-8")
    console.print(f"Advisory recheck report (Markdown): {md}")


def _print_recheck_findings(
    con: Any, no_longer_reported: list, unverified: list, remaining: list, newly_found: list, coverage_complete: bool
) -> None:
    from rich.table import Table

    con.print("Rechecks baseline package versions; installed state was not inspected and remediation is not verified.")
    if not coverage_complete:
        con.print(f"[yellow]Incomplete advisory coverage: {len(unverified)} baseline advisories remain unverified.[/yellow]")

    # ── Print results ─────────────────────────────────────────────────────────
    if no_longer_reported:
        con.print(f"  [green bold]✓ No longer reported ({len(no_longer_reported)}):[/green bold]")
        for r in no_longer_reported:
            con.print(f"    [green]✓[/green]  {r['id']}  {r['package']} ({r['ecosystem']})")

    if remaining:
        con.print(f"\n  [red bold]✗ Still reported for baseline versions ({len(remaining)}):[/red bold]")
        tbl = Table(show_header=True, header_style="bold red", box=None, padding=(0, 2))
        tbl.add_column("CVE / Advisory")
        tbl.add_column("Package")
        tbl.add_column("Severity")
        tbl.add_column("Fix available")
        for r in remaining:
            fix = r.get("fixed_version") or "[red dim]none[/red dim]"
            sev = r["severity"].upper()
            sev_style = "red" if sev in ("CRITICAL", "HIGH") else "yellow"
            tbl.add_row(r["id"], f"{r['package']} ({r['ecosystem']})", f"[{sev_style}]{sev}[/{sev_style}]", fix)
        con.print(tbl)
        for r in remaining:
            if r.get("fixed_version"):
                eco = r["ecosystem"].lower()
                name = r["package"].split("@")[0]
                fix = r["fixed_version"]
                if eco == "pypi":
                    con.print(f"    [cyan]pip install '{name}>={fix}'[/cyan]")
                elif eco == "npm":
                    con.print(f"    [cyan]npm install {name}@{fix}[/cyan]")
                elif eco == "go":
                    con.print(f"    [cyan]go get {name}@v{fix}[/cyan]")
                elif eco == "cargo":
                    con.print(f"    [cyan]cargo update -p {name}[/cyan]")

    if newly_found:
        con.print(f"\n  [yellow bold]⚠ New findings ({len(newly_found)}) — not in baseline:[/yellow bold]")
        for r in newly_found:
            con.print(f"    [yellow]![/yellow]  {r['id']}  {r['package']}  severity: {r['severity']}")

    # ── Summary ───────────────────────────────────────────────────────────────
    con.print()
    con.print(
        f"  No longer reported: [green]{len(no_longer_reported)}[/green]  "
        f"Remaining: [{'red' if remaining else 'green'}]{len(remaining)}[/{'red' if remaining else 'green'}]  "
        f"New: [{'yellow' if newly_found else 'dim'}]{len(newly_found)}[/{'yellow' if newly_found else 'dim'}]"
    )


def run_recheck(baseline: str, output: str | None, md: str | None, enrich: bool) -> None:
    from rich.console import Console

    con = Console(stderr=True)
    con.print(f"\n  [bold blue]Advisory Recheck[/bold blue]  —  baseline: [bold]{baseline}[/bold]\n")

    blast_radii, vuln_packages = _load_baseline_versions(baseline, con)

    packages, fresh_results, coverage_complete = query_baseline_versions(vuln_packages, con)

    no_longer_reported, unverified, remaining, newly_found = _compare_advisories(
        blast_radii, packages, fresh_results, coverage_complete, enrich
    )

    _print_recheck_findings(con, no_longer_reported, unverified, remaining, newly_found, coverage_complete)

    # ── Write outputs ─────────────────────────────────────────────────────────
    from datetime import datetime, timezone

    verification = {
        "type": "advisory_recheck",
        "remediation_verified": False,
        "scan_outcome": "complete" if coverage_complete else "partial",
        "baseline": str(baseline),
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "no_longer_reported": len(no_longer_reported),
            "unverified": len(unverified),
            "remaining": len(remaining),
            "newly_found": len(newly_found),
            "packages_rescanned": len(vuln_packages),
        },
        "no_longer_reported": no_longer_reported,
        "unverified": unverified,
        "remaining": remaining,
        "newly_found": newly_found,
    }

    write_recheck_outputs(verification, output, md, con)

    con.print()
    sys.exit(2 if not coverage_complete else 1 if remaining or newly_found else 0)


def _load_baseline_versions(baseline: str, con: Any) -> tuple[list, list]:
    from agent_bom.package_utils import normalize_package_name

    # ── Load baseline ─────────────────────────────────────────────────────────
    try:
        baseline_data = load_report(Path(baseline))
    except Exception:
        con.print("  [red]Error loading baseline: provide a valid agent-bom JSON report.[/red]")
        sys.exit(2)

    blast_radii = baseline_data.get("blast_radius", [])
    if not blast_radii:
        con.print("  [green]✓[/green] Baseline has no vulnerabilities — nothing to verify.")
        sys.exit(0)

    # ── Extract unique vulnerable packages from baseline ──────────────────────
    seen: set[tuple[str, str, str]] = set()
    vuln_packages: list[tuple[str, str, str]] = []  # (ecosystem, name, version)
    for br in blast_radii:
        pkg_str = br.get("package", "")  # "name@version"
        eco = br.get("ecosystem", "pypi").lower()
        if "@" in pkg_str:
            name, ver = pkg_str.rsplit("@", 1)
        else:
            name, ver = pkg_str, ""
        if not name or not ver or not br.get("vulnerability_id"):
            con.print("[yellow]Baseline advisory is missing its package, version or identifier; recheck is incomplete.[/yellow]")
            sys.exit(2)
        name = normalize_package_name(name, eco)
        if ver and (eco, name, ver) not in seen:
            seen.add((eco, name, ver))
            vuln_packages.append((eco, name, ver))

    if not vuln_packages:
        con.print("  [yellow]Could not extract package versions from baseline.[/yellow]")
        sys.exit(2)

    con.print(f"  Re-scanning [bold]{len(vuln_packages)}[/bold] previously vulnerable package(s)...\n")

    return blast_radii, vuln_packages


def _compare_advisories(
    blast_radii: list, packages: list, fresh_results: dict, coverage_complete: bool, enrich: bool
) -> tuple[list, list, list, list]:
    from agent_bom.package_utils import normalize_package_name
    from agent_bom.scanners import build_vulnerabilities

    # ── Optional NVD/EPSS/KEV enrichment ─────────────────────────────────────
    if enrich:
        try:
            from agent_bom.enrichment import enrich_vulnerabilities

            for pkg in packages:
                key = f"{pkg.ecosystem.lower()}:{normalize_package_name(pkg.name, pkg.ecosystem)}@{pkg.version}"
                vulns = [build_vulnerabilities([v], pkg) for v in fresh_results.get(key, [])]
                flat = [v for sub in vulns for v in sub]
                asyncio.run(enrich_vulnerabilities(flat))
        except Exception as exc:
            logger.debug("Re-scan enrichment failed: %s", type(exc).__name__)

    # ── Compare before vs after ───────────────────────────────────────────────
    # Build vuln-id sets from baseline
    baseline_vuln_ids: dict[str, set[str]] = {}  # pkg_key → set of vuln IDs
    for br in blast_radii:
        pkg_str = br.get("package", "")
        eco = br.get("ecosystem", "pypi").lower()
        name, version = pkg_str.rsplit("@", 1)
        pkg_key = f"{eco}:{normalize_package_name(name, eco)}@{version}"
        vid = br.get("vulnerability_id", "")
        baseline_vuln_ids.setdefault(pkg_key, set()).add(vid)

    no_longer_reported: list[dict] = []
    unverified: list[dict] = []
    remaining: list[dict] = []
    newly_found: list[dict] = []

    for pkg in packages:
        key = f"{pkg.ecosystem.lower()}:{normalize_package_name(pkg.name, pkg.ecosystem)}@{pkg.version}"
        baseline_key = f"{pkg.ecosystem.lower()}:{normalize_package_name(pkg.name, pkg.ecosystem)}@{pkg.version}"
        old_ids = baseline_vuln_ids.get(baseline_key, set())
        fresh_vulns = build_vulnerabilities(fresh_results.get(key, []), pkg)
        new_ids = {v.id for v in fresh_vulns}

        for vid in old_ids - new_ids:
            (no_longer_reported if coverage_complete else unverified).append(
                {"id": vid, "package": f"{pkg.name}@{pkg.version}", "ecosystem": pkg.ecosystem}
            )
        for vid in old_ids & new_ids:
            v = next((x for x in fresh_vulns if x.id == vid), None)
            remaining.append(
                {
                    "id": vid,
                    "package": f"{pkg.name}@{pkg.version}",
                    "ecosystem": pkg.ecosystem,
                    "severity": v.severity.value if v else "unknown",
                    "fixed_version": v.fixed_version if v else None,
                }
            )
        for vid in new_ids - old_ids:
            v = next((x for x in fresh_vulns if x.id == vid), None)
            newly_found.append(
                {
                    "id": vid,
                    "package": f"{pkg.name}@{pkg.version}",
                    "ecosystem": pkg.ecosystem,
                    "severity": v.severity.value if v else "unknown",
                }
            )

    return no_longer_reported, unverified, remaining, newly_found
