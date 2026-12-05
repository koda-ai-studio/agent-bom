"""CycloneDX ``cryptographic-asset`` components for the CBOM side block.

Algorithms are emitted once per variant (``RSA-2048``, ``AES-ECB``) with every
source occurrence as evidence. Certificates carry their public metadata and
reference the algorithm and public-key components they use. Each source or key
file becomes a ``file`` component that depends on the crypto it uses, and a
resolved crypto library ``provides`` the algorithms called through its API.

Fields are limited to those present in both CycloneDX 1.6 and 1.7.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from agent_bom.cbom.libraries import library_pq_status
from agent_bom.cbom.models import CryptoAsset

_MAX_OCCURRENCES = 50
_OIDS = {
    "RSA": "1.2.840.113549.1.1.1",
    "ECDSA": "1.2.840.10045.2.1",
    "Ed25519": "1.3.101.112",
    "X25519": "1.3.101.110",
    "MD5": "1.2.840.113549.2.5",
    "SHA-1": "1.3.14.3.2.26",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
}
# NIST SP 800-57 Part 1 Rev. 5, Table 2: classical security strength in bits.
_FACTORING_STRENGTH = {1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256}
_CURVE_STRENGTH = {"P-256": 128, "P-384": 192, "P-521": 256, "secp256k1": 128}
_FIXED_STRENGTH = {"Ed25519": 128, "X25519": 128, "Ed448": 224, "X448": 224}
# FIPS 203 / FIPS 204 parameter-set security categories.
_PQ_CATEGORY = {
    ("ML-KEM", "512"): 1,
    ("ML-KEM", "768"): 3,
    ("ML-KEM", "1024"): 5,
    ("ML-DSA", "44"): 2,
    ("ML-DSA", "65"): 3,
    ("ML-DSA", "87"): 5,
}
_FUNCTIONS = {
    "hash": ["digest"],
    "signature": ["sign", "verify"],
    "pke": ["encrypt", "decrypt"],
    "key-agree": ["keygen"],
    "kem": ["encapsulate", "decapsulate"],
}
_FUNCTIONS |= {"block-cipher": ["encrypt", "decrypt"], "stream-cipher": ["encrypt", "decrypt"]}


def _ref(*parts: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "-", "crypto-" + "-".join(p for p in parts if p))[:200]


def _assets(report: Any) -> list[CryptoAsset]:
    block = (getattr(report, "ai_inventory_data", None) or {}).get("crypto_bom")
    if not isinstance(block, dict):
        return []
    return [CryptoAsset.from_dict(raw) for raw in block.get("assets") or [] if isinstance(raw, dict)]


def _props(asset: CryptoAsset) -> list[dict[str, str]]:
    props = [{"name": "agent-bom:quantum-readiness", "value": asset.classification}]
    props += [{"name": "agent-bom:quantum-readiness-reason", "value": reason} for reason in asset.reasons[:5]]
    if not asset.readable:
        props.append({"name": "agent-bom:readable", "value": "false"})
        if asset.unreadable_reason:
            props.append({"name": "agent-bom:unreadable-reason", "value": asset.unreadable_reason})
    return props


def _algorithm_properties(asset: CryptoAsset) -> dict[str, Any]:
    props: dict[str, Any] = {"primitive": asset.primitive if asset.algorithm != "unknown" else "unknown"}
    if asset.parameter_set or asset.key_size:
        props["parameterSetIdentifier"] = str(asset.parameter_set or asset.key_size)
    for key, value in (("curve", asset.curve), ("mode", asset.mode), ("padding", asset.padding)):
        if value:
            props[key] = value
    if asset.primitive in _FUNCTIONS:
        props["cryptoFunctions"] = list(_FUNCTIONS[asset.primitive])
    strength = _classical_strength(asset)
    if strength is not None:
        props["classicalSecurityLevel"] = strength
    category = _PQ_CATEGORY.get((asset.algorithm, asset.parameter_set or ""))
    if category is not None:
        props["nistQuantumSecurityLevel"] = category
    elif asset.algorithm in {"RSA", "DSA", "DH", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448"}:
        props["nistQuantumSecurityLevel"] = 0
    return props


def _classical_strength(asset: CryptoAsset) -> Optional[int]:
    if asset.algorithm in {"RSA", "DSA", "DH"} and asset.key_size:
        return _FACTORING_STRENGTH.get(asset.key_size)
    if asset.curve:
        return _CURVE_STRENGTH.get(asset.curve)
    return _FIXED_STRENGTH.get(asset.algorithm)


def _occurrence(asset: CryptoAsset) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": asset.file}
    if asset.line:
        occ["line"] = asset.line
    if asset.api and not asset.api.startswith("file:"):
        occ["symbol"] = asset.api[:200]
    return occ


class _Builder:
    def __init__(self) -> None:
        self.components: dict[str, dict[str, Any]] = {}
        self.file_deps: dict[str, set[str]] = {}
        self.library_refs: dict[str, set[str]] = {}

    def use(self, asset: CryptoAsset, ref: str) -> None:
        self.file_deps.setdefault(asset.file, set()).add(ref)
        if asset.library:
            self.library_refs.setdefault(asset.library.lower(), set()).add(ref)

    def algorithm(self, asset: CryptoAsset) -> str:
        if asset.asset_type == "protocol":
            return self._protocol(asset)
        suffix = "non-security" if asset.classification == "non-security-use" else ""
        ref = _ref("algorithm", asset.variant, suffix)
        component = self.components.get(ref)
        if component is None:
            component = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": asset.variant,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": _algorithm_properties(asset)},
                "evidence": {"occurrences": []},
                "properties": _props(asset),
            }
            oid = _OIDS.get(f"{asset.algorithm}-{asset.parameter_set}") or _OIDS.get(asset.algorithm)
            if oid:
                component["cryptoProperties"]["oid"] = oid
            self.components[ref] = component
        occurrences = component["evidence"]["occurrences"]
        if len(occurrences) < _MAX_OCCURRENCES:
            occurrences.append(_occurrence(asset))
        return ref

    def _protocol(self, asset: CryptoAsset) -> str:
        ref = _ref("protocol", asset.algorithm)
        if ref not in self.components:
            is_tls = asset.algorithm.startswith("TLS")
            self.components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": asset.algorithm,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls" if is_tls else "other", "version": asset.algorithm.removeprefix("TLSv")},
                },
                "evidence": {"occurrences": []},
                "properties": _props(asset),
            }
        occurrences = self.components[ref]["evidence"]["occurrences"]
        if len(occurrences) < _MAX_OCCURRENCES:
            occurrences.append(_occurrence(asset))
        return ref

    def material(self, asset: CryptoAsset) -> str:
        alg_ref = self.algorithm(asset) if asset.algorithm != "unknown" else None
        if asset.asset_type == "certificate" and asset.certificate:
            return self._certificate(asset, alg_ref)
        kind = {"public-key": "public-key", "private-key": "private-key"}.get(asset.material_type or "", "other")
        ref = _ref("material", kind, asset.file, str(asset.line or ""))
        rcm: dict[str, Any] = {"type": kind}
        if alg_ref:
            rcm["algorithmRef"] = alg_ref
        if asset.key_size:
            rcm["size"] = asset.key_size
        name = f"{asset.variant if asset.algorithm != 'unknown' else (asset.material_type or 'key material')} {kind} ({asset.file})"
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm},
            "evidence": {"occurrences": [_occurrence(asset)]},
            "properties": _props(asset) + ([{"name": "agent-bom:container-format", "value": asset.language}] if kind == "other" else []),
        }
        return ref

    def _certificate(self, asset: CryptoAsset, alg_ref: Optional[str]) -> str:
        cert = asset.certificate or {}
        ref = _ref("certificate", str(cert.get("sha256_fingerprint") or f"{asset.file}-{asset.line}")[:64])
        sig_name = str(cert.get("signature_algorithm") or "unknown")
        sig_ref = _ref("algorithm", "signature", sig_name)
        self.components.setdefault(
            sig_ref,
            {
                "type": "cryptographic-asset",
                "bom-ref": sig_ref,
                "name": sig_name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]},
                    **({"oid": cert["signature_algorithm_oid"]} if cert.get("signature_algorithm_oid") else {}),
                },
            },
        )
        key_ref = _ref("material", "public-key", ref)
        rcm: dict[str, Any] = {"type": "public-key"}
        if alg_ref:
            rcm["algorithmRef"] = alg_ref
        if asset.key_size:
            rcm["size"] = asset.key_size
        self.components[key_ref] = {
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": f"{asset.variant} public key",
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm},
        }
        props = _props(asset) + [
            {"name": "agent-bom:self-signed", "value": str(bool(cert.get("self_signed"))).lower()},
            {"name": "agent-bom:expired", "value": str(bool(cert.get("expired"))).lower()},
        ]
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": str(cert.get("subject") or asset.file)[:256],
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": str(cert.get("subject") or ""),
                    "issuerName": str(cert.get("issuer") or ""),
                    "notValidBefore": str(cert.get("not_before") or ""),
                    "notValidAfter": str(cert.get("not_after") or ""),
                    "signatureAlgorithmRef": sig_ref,
                    "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509",
                    "certificateExtension": asset.file.rsplit(".", 1)[-1] if "." in asset.file else asset.language,
                },
            },
            "evidence": {"occurrences": [_occurrence(asset)]},
            "properties": props,
        }
        return ref


def _package_refs(report: Any) -> dict[str, str]:
    """Lower-cased package name -> the package component bom-ref the CycloneDX exporter assigns."""
    refs: dict[str, str] = {}
    for agent in getattr(report, "agents", []) or []:
        for server in agent.mcp_servers:
            for pkg in server.packages:
                refs.setdefault(str(pkg.name).lower(), re.sub(r"[^a-zA-Z0-9._-]", "-", f"pkg-{pkg.stable_id}"))
    return refs


def crypto_components(report: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (components, dependencies) for the report's CBOM side block.

    A crypto library present among the report's packages declares the
    algorithms called through its API with ``provides``.
    """
    package_refs = _package_refs(report)
    builder = _Builder()
    for asset in _assets(report):
        ref = builder.material(asset) if asset.asset_type in {"certificate", "related-crypto-material"} else builder.algorithm(asset)
        builder.use(asset, ref)
    components = list(builder.components.values())
    dependencies: list[dict[str, Any]] = []
    for file in sorted(builder.file_deps):
        file_ref = _ref("file", file)
        components.append({"type": "file", "bom-ref": file_ref, "name": file})
        dependencies.append({"ref": file_ref, "dependsOn": sorted(builder.file_deps[file])})
    for library, refs in sorted(builder.library_refs.items()):
        pkg_ref = package_refs.get(library)
        if pkg_ref:
            dependencies.append({"ref": pkg_ref, "provides": sorted(refs)})
    return components, dependencies


def crypto_library_properties(pkg: Any) -> list[dict[str, str]]:
    """``agent-bom:`` properties for a package that is a known crypto library."""
    status = library_pq_status(str(getattr(pkg, "ecosystem", "") or ""), str(getattr(pkg, "name", "") or ""), getattr(pkg, "version", None))
    if status is None:
        return []
    props = [
        {"name": "agent-bom:crypto-library", "value": "true"},
        {"name": "agent-bom:pq-algorithms-status", "value": status["pq_status"]},
    ]
    if status["pq_algorithms"]:
        props.append({"name": "agent-bom:pq-algorithms", "value": ",".join(status["pq_algorithms"])})
    return props
