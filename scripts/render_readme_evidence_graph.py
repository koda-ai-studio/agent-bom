#!/usr/bin/env python3
"""Render selected, hash-pinned lab relationships for the README; no topology inference."""

from __future__ import annotations

import argparse
import hashlib
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROOF = ROOT / "examples/reference-evidence-lab/generated/correlation-proof.json"
# Display aliases only. IDs, relationships and evidence tiers must exist in the proof.
NODES = {
    "agent": ("agent:model:reference-workload", "Reference workload", "Agent", "agent"),
    "server": ("server:mcp:document-review", "document-review", "MCP server", "server"),
    "tool": ("tool:runtime:render-untrusted-image", "render_untrusted_image", "Tool", "tool"),
    "package": ("package:mcp:pillow", "pillow@9.0.0", "Package", "package"),
    "finding": ("vulnerability:sbom:cve-2023-4863", "CVE-2023-4863", "Advisory match", "finding"),
    "identity": ("identity:model:reference-workload", "Workload identity", "Modeled identity", "identity"),
    "data": ("data-store:reference-customer-records", "Customer records", "Modeled data asset", "data"),
}
LINKS = (
    ("agent", "uses", "server", "Uses", "MCP configuration", "static_scan"),
    ("server", "provides_tool", "tool", "Provides tool", "MCP configuration", "static_scan"),
    ("server", "depends_on", "package", "Depends on", "Modeled · image binding", "modeled_infrastructure"),
    ("package", "vulnerable_to", "finding", "Matches advisory", "Bundled scanner", "static_scan"),
    ("agent", "authenticates_as", "identity", "Identity binding", "Modeled · not authenticated", "modeled_infrastructure"),
    ("identity", "has_permission", "data", "Permission grant", "Modeled · not exercised", "modeled_infrastructure"),
)
ICONS = {
    "agent": '<rect x="-12" y="-8" width="24" height="19" rx="4"/><path d="M0-8v-6M-17-2v9M17-2v9M-5 0v3M5 0v3"/>',
    "server": '<rect x="-14" y="-13" width="28" height="11" rx="3"/>'
    '<rect x="-14" y="3" width="28" height="11" rx="3"/><path d="M-8-8h1M-8 8h1M0-8h8M0 8h8"/>',
    "tool": '<path d="m-12-10 9 10-9 10M3 10h12"/>',
    "package": '<path d="m0-16 15 8v17L0 17-15 9V-8ZM-15-8 0 0l15-8M0 0v17M-8-12 7-4v9"/>',
    "finding": '<path d="m0-16 17 30h-34ZM0-5v9M0 9v1"/>',
    "identity": '<circle cy="-7" r="7"/><path d="M-13 15v-3a13 13 0 0 1 26 0v3"/>',
    "data": '<ellipse cy="-10" rx="14" ry="6"/><path d="M-14-10v20c0 8 28 8 28 0v-20M-14 0c0 8 28 8 28 0"/>',
}


def load_proof() -> dict:
    raw = PROOF.read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if PROOF.with_suffix(".sha256").read_text().strip() != digest:
        raise ValueError("Reference proof digest mismatch; regenerate the lab")
    proof = json.loads(raw)
    for receipt in proof["source_artifacts"].values():
        source = (ROOT / receipt["path"]).resolve()
        if not source.is_relative_to(ROOT) or "sha256:" + hashlib.sha256(source.read_bytes()).hexdigest() != receipt["sha256"]:
            raise ValueError("Reference source digest mismatch; regenerate the lab")
    return proof


def validate(proof: dict) -> None:
    graph = proof["capture_fixture"]["graph"]
    ids = {node["id"] for node in graph["nodes"]}
    if not {node[0] for node in NODES.values()} <= ids:
        raise ValueError("Missing reference node")
    edges = {(edge["source"], edge["relationship"], edge["target"]): edge for edge in graph["edges"]}
    for source, rel, target, _, _, tier in LINKS:
        edge = edges.get((NODES[source][0], rel, NODES[target][0]))
        if edge is None:
            raise ValueError(f"Missing reference relationship: {rel}")
        if edge.get("evidence", {}).get("tier") != tier:
            raise ValueError(f"Unexpected evidence tier for {rel}; review diagram wording")
    runtime = proof["runtime_control"]
    if (runtime.get("allow_result"), runtime.get("strict_block"), runtime.get("verification")) != (
        "upstream_called",
        "verified",
        "live_jsonrpc_gateway_smoke",
    ):
        raise ValueError("Local gateway receipts do not support caption")


def text(x: float, y: float, value: str, cls: str = "", anchor: str = "middle") -> str:
    return f'<text x="{x}" y="{y}" class="{cls}" text-anchor="{anchor}">{escape(value)}</text>'


def edge_svg(link: tuple, geometry: tuple, mobile: bool) -> str:
    source, rel, target, label, evidence, tier = link
    path, x, y = geometry
    modeled = tier == "modeled_infrastructure"
    if mobile:
        evidence = {
            "MCP configuration": "Config",
            "Modeled · image binding": "Modeled",
            "Bundled scanner": "Scanner",
            "Modeled · not authenticated": "Modeled; not authenticated",
            "Modeled · not exercised": "Modeled; not exercised",
        }[evidence]
    width = max(len(label), len(evidence)) * (6.8 if mobile else 8.6) + 18
    dash = 'stroke-dasharray="7 5"' if modeled else ""
    return (
        f'<g data-source="{NODES[source][0]}" data-target="{NODES[target][0]}" data-relationship="{rel}" data-tier="{tier}">'
        f'<path d="{path}" class="edge" marker-end="url(#arrow)" {dash}/>'
        f'<rect x="{x - width / 2}" y="{y - 18}" width="{width}" height="45" rx="6" class="label-bg"/>'
        + text(x, y, label, "edge-label")
        + text(x, y + 20, evidence, "evidence")
        + "</g>"
    )


def render(proof: dict, theme: str, mobile: bool = False) -> str:
    validate(proof)
    dark = theme == "dark"
    bg, fg, muted, line, fill = (
        ("#101820", "#eef4fa", "#aebfd0", "#9aafc3", "#172737") if dark else ("#ffffff", "#142b42", "#4b6278", "#597188", "#edf4fa")
    )
    accent, danger = ("#78b9f8", "#ff8e99") if dark else ("#1761a5", "#b3263e")
    width, height = (390, 1020) if mobile else (1100, 820)
    positions = dict(
        zip(
            NODES,
            [(95, 150), (95, 350), (95, 550), (285, 350), (285, 550), (95, 790), (285, 790)]
            if mobile
            else [(150, 190), (550, 190), (950, 190), (550, 400), (950, 400), (150, 610), (550, 610)],
            strict=True,
        )
    )
    geometry = (
        [
            ("M95 238V310", 95, 260),
            ("M95 438V510", 95, 460),
            ("M131 350H245", 190, 293),
            ("M285 438V510", 285, 460),
            ("M59 150H24V705H95V750", 146, 690),
            ("M131 790H245", 190, 733),
        ]
        if mobile
        else [
            ("M188 190H508", 350, 177),
            ("M588 190H908", 750, 177),
            ("M550 280V358", 550, 302),
            ("M588 400H908", 750, 387),
            ("M150 280V568", 150, 402),
            ("M188 610H508", 350, 597),
        ]
    )
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        'role="img" aria-labelledby="title desc">',
        '<title id="title">From MCP configuration to findings and modeled permissions</title>',
        '<desc id="desc">Selected relationships from the reference evidence lab. Solid arrows are parsed or scanned; '
        + "dashed arrows are modeled. No exploit or cloud access demonstrated.</desc>",
        "<!-- Generated by scripts/render_readme_evidence_graph.py; do not edit. -->",
        f"<metadata>sha256:{hashlib.sha256(json.dumps(proof, sort_keys=True).encode()).hexdigest()}</metadata>",
        f"<style>text{{font-family:Arial,Helvetica,sans-serif;fill:{fg};font-size:{14 if mobile else 18}px}}"
        f".heading{{font-size:{18 if mobile else 25}px;font-weight:700}}.name,.edge-label{{font-weight:600}}"
        f".evidence,.kind{{fill:{muted};font-size:{12 if mobile else 15}px}}.edge{{stroke:{line};stroke-width:2;fill:none}}"
        f".label-bg{{fill:{bg}}}.icon{{stroke:{accent};stroke-width:2;fill:none;stroke-linecap:round;stroke-linejoin:round}}</style>",
        f'<rect width="{width}" height="{height}" rx="16" fill="{bg}"/>',
        f'<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0 0 10 5 0 10Z" fill="{line}"/></marker></defs>',
        text(24 if mobile else 40, 38 if mobile else 45, "Configuration, findings & permissions", "heading", "start")
        if not mobile
        else text(195, 35, "Configuration, findings & permissions", "heading"),
        text(width / 2, 65 if mobile else 77, "Reference lab · modeled local infrastructure", "evidence"),
    ]
    out.extend(edge_svg(link, geo, mobile) for link, geo in zip(LINKS, geometry, strict=True))
    raw_nodes = {node["id"]: node for node in proof["capture_fixture"]["graph"]["nodes"]}
    for key, (node_id, label, kind, icon) in NODES.items():
        x, y = positions[key]
        color = danger if key == "finding" else accent
        out += [
            f'<g data-node="{node_id}"><title>{escape(raw_nodes[node_id]["label"])}</title>',
            f'<circle cx="{x}" cy="{y}" r="34" fill="{fill}" stroke="{color}" stroke-width="2"/>',
            f'<g transform="translate({x} {y})" class="icon">{ICONS[icon]}</g>',
            text(x, y + 57, label if not (mobile and key == "tool") else "render_untrusted_", "name"),
            text(x, y + 75, "image · Tool" if mobile and key == "tool" else kind, "kind"),
            "</g>",
        ]
    footer = 905 if mobile else 735
    out += [
        f'<path d="M24 {footer - 24}H{width - 24}" stroke="{line}" opacity=".35"/>',
        text(width / 2, footer, "Solid: parsed / scanned · Dashed: modeled", "evidence"),
        text(width / 2, footer + 27, "Local gateway: tool call observed; policy block verified.", "evidence")
        if not mobile
        else text(width / 2, footer + 27, "Local gateway: call observed; block verified.", "evidence"),
        text(width / 2, footer + 53, "No exploit or cloud access demonstrated", "evidence"),
        "</svg>\n",
    ]
    return "\n".join(out)


def filename(theme: str, mobile: bool = False) -> str:
    return f"readme-evidence-{theme}{'-mobile' if mobile else ''}.svg"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    proof = load_proof()
    stale = []
    for theme in ("dark", "light"):
        for mobile in (False, True):
            target = ROOT / "docs/images" / filename(theme, mobile)
            value = render(proof, theme, mobile)
            if args.check:
                if not target.exists() or target.read_text() != value:
                    stale.append(target.name)
            else:
                target.write_text(value)
    if stale:
        print("Stale README graphs: " + ", ".join(stale))
        return 1
    print("README evidence graphs verified" if args.check else "Rendered README evidence graphs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
