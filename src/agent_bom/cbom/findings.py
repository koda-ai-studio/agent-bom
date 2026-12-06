"""Quantum-readiness findings from the CBOM side block.

Only ``weak-now`` and ``vulnerable-to-quantum`` assets become findings;
``pq-ready`` and ``hybrid`` stay informational inventory in the CBOM.
Weak-now findings are misconfigurations with a real severity (high for broken
primitives, short keys and SHA-1/MD5 signatures; medium for ECB, static IVs
and old TLS) and they gate ``--fail-on-severity``. Vulnerable-to-quantum
findings are informational (low) and never gate.

Ranking uses only reach the report already holds: an asset whose file sits
inside a discovered MCP server's working directory is linked to that server
and its agents. Key exchange and encryption rank above signatures for the
quantum class, because recorded traffic can be decrypted later.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from agent_bom.cbom.classify import FINDING_CLASSES, QUANTUM_VULNERABLE, WEAK_NOW, weak_severity
from agent_bom.cbom.families import algorithm_family
from agent_bom.cbom.models import CryptoAsset
from agent_bom.compliance_hub import apply_hub_classification
from agent_bom.finding import Asset, Finding, FindingSource, FindingType, stable_id
from agent_bom.security import sanitize_text

RULE_ID = "cbom/quantum-readiness"
QUANTUM_SEVERITY = "low"
_BASE_RISK = {WEAK_NOW: 6.0, QUANTUM_VULNERABLE: 3.5}
_HARVEST_PRIMITIVES = frozenset({"key-agree", "kem", "pke"})
_CERT_LONG_LIVED_DAYS = 365 * 5
_EVIDENCE_FIELDS: tuple[str, ...] = ("algorithm", "variant", "primitive", "key_size", "curve", "mode", "padding", "parameter_set")
_EVIDENCE_FIELDS += ("api", "library", "language", "material_type", "static_iv", "key_file")


def crypto_findings(ai_inventory: Any, agents: Optional[list[Any]] = None) -> list[Finding]:
    """Findings for the ``crypto_bom`` side block of *ai_inventory*; empty when the scan did not run."""
    block = ai_inventory.get("crypto_bom") if isinstance(ai_inventory, dict) else None
    if not isinstance(block, dict):
        return []
    root = str(block.get("root") or "")
    servers = _mcp_server_dirs(agents or [])
    findings: dict[str, Finding] = {}
    for raw in block.get("assets") or []:
        if not isinstance(raw, dict):
            continue
        asset = CryptoAsset.from_dict(raw)
        if asset.classification not in FINDING_CLASSES:
            continue
        finding = _finding(asset, _linked(root, asset.file, servers))
        findings.setdefault(finding.id, finding)
    return list(findings.values())


def _mcp_server_dirs(agents: list[Any]) -> list[tuple[Path, str, str]]:
    out: list[tuple[Path, str, str]] = []
    for agent in agents:
        for server in getattr(agent, "mcp_servers", []) or []:
            working_dir = getattr(server, "working_dir", None)
            if working_dir and getattr(server, "is_mcp_surface", False):
                try:
                    out.append((Path(working_dir).resolve(), str(server.name), str(agent.name)))
                except (OSError, RuntimeError):
                    continue
    return out


def _linked(root: str, file: str, servers: list[tuple[Path, str, str]]) -> tuple[list[str], list[str]]:
    if not root or not servers:
        return [], []
    try:
        target = (Path(root) / file).resolve()
    except (OSError, RuntimeError):
        return [], []
    hits = [(server, agent) for directory, server, agent in servers if target.is_relative_to(directory)]
    return sorted({s for s, _ in hits}), sorted({a for _, a in hits})


def _cwes(asset: CryptoAsset) -> list[str]:
    if asset.classification != WEAK_NOW:
        return []
    cwes = {"CWE-327"}
    if asset.primitive == "hash" or asset.algorithm in {"MD5", "SHA-1"}:
        cwes.add("CWE-328")
    if asset.key_size is not None and asset.algorithm in {"RSA", "DSA", "DH"}:
        cwes.add("CWE-326")
    if asset.static_iv:
        cwes.add("CWE-1204")
    return sorted(cwes)


def _remediation(asset: CryptoAsset) -> str:
    if asset.classification == WEAK_NOW:
        return (
            "Replace with a current algorithm: SHA-256 or stronger for hashing and signatures, AES-GCM with a random "
            "nonce per message, RSA/DH of at least 3072 bits where classical keys are still needed, and TLS 1.2+."
        )
    if asset.primitive in _HARVEST_PRIMITIVES:
        return "Plan migration of key exchange and encryption to ML-KEM (FIPS 203), or a hybrid such as X25519+ML-KEM-768."
    return "Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a hybrid during the transition."


def _rank(asset: CryptoAsset, linked: bool) -> tuple[float, list[str]]:
    score = _BASE_RISK[asset.classification]
    basis = [asset.classification]
    if asset.classification == QUANTUM_VULNERABLE and asset.primitive in _HARVEST_PRIMITIVES:
        score += 1.0
        basis.append("key exchange or encryption: exposed to harvest-now-decrypt-later")
    certificate = asset.certificate or {}
    if certificate.get("not_after") and not certificate.get("expired"):
        try:
            if datetime.fromisoformat(str(certificate["not_after"])) > datetime.now(timezone.utc) + timedelta(days=_CERT_LONG_LIVED_DAYS):
                score += 0.5
                basis.append("certificate valid for more than five years")
        except ValueError:
            # Invalid certificate `not_after` format: keep base score and continue.
            pass
    if linked:
        score += 1.0
        basis.append("inside a discovered MCP server's working directory")
    return min(score, 10.0), basis


def _finding(asset: CryptoAsset, link: tuple[list[str], list[str]]) -> Finding:
    servers, agents = link
    variant = sanitize_text(asset.variant, max_len=120)
    file = sanitize_text(asset.file, max_len=500)
    risk, basis = _rank(asset, bool(servers))
    label = "Weak cryptography" if asset.classification == WEAK_NOW else "Quantum-vulnerable cryptography"
    where = f"{file}:{asset.line}" if asset.line else file
    evidence: dict[str, Any] = {
        "rule_id": RULE_ID,
        "quantum_readiness": asset.classification,
        "algorithm_family": algorithm_family(asset.algorithm),
        "file": file,
        "line": asset.line,
        "reasons": [sanitize_text(r, max_len=200) for r in asset.reasons],
        "rank_basis": basis,
        "severity_source": "quantum-readiness-class",
    }
    for name in _EVIDENCE_FIELDS:
        value = getattr(asset, name)
        if value not in (None, "", False):
            evidence[name] = sanitize_text(value, max_len=200) if isinstance(value, str) else value
    if asset.certificate:
        evidence["certificate"] = dict(asset.certificate)
    if not asset.readable:
        evidence["readable"] = False
        evidence["unreadable_reason"] = sanitize_text(asset.unreadable_reason or "", max_len=200)
    is_material = asset.asset_type in {"certificate", "related-crypto-material"}
    finding = Finding(
        finding_type=FindingType.QUANTUM_READINESS,
        source=FindingSource.CRYPTO_SCAN,
        asset=Asset(
            name=f"{variant} in {file}",
            asset_type="crypto_material_file" if is_material else "source_file",
            identifier=file or None,
            location=file or None,
        ),
        severity=weak_severity(asset) if asset.classification == WEAK_NOW else QUANTUM_SEVERITY,
        severity_source="quantum-readiness-class",
        title=f"{label}: {variant}" + (f" via {sanitize_text(asset.api, max_len=120)}" if not is_material else ""),
        description=f"{variant} at {where}. " + "; ".join(asset.reasons) + ".",
        cwe_ids=_cwes(asset),
        remediation_guidance=_remediation(asset),
        evidence=evidence,
        risk_score=risk,
        affected_servers=servers,
        affected_agents=agents,
        id=crypto_finding_id(asset),
    )
    return apply_hub_classification(finding)


def crypto_finding_id(asset: CryptoAsset) -> str:
    """The id the finding for *asset* carries, so an inventory row can open its finding."""
    file, variant = sanitize_text(asset.file, max_len=500), sanitize_text(asset.variant, max_len=120)
    return stable_id("crypto", file, str(asset.line or ""), variant, asset.api)
