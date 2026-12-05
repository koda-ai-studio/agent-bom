"""Known crypto libraries and the first release that offers each post-quantum algorithm.

The table is small on purpose: every row cites the upstream source it was
read from, and a library with no recorded post-quantum release says so as
"none-recorded" rather than "no", because the table can lag upstream.

Table reviewed 2026-12-05.
"""

from __future__ import annotations

from typing import Any, Optional

from agent_bom.core.versions.ordering import compare_version_order

_ALL = "*"  # every release: post-quantum algorithms are the library's purpose

# (ecosystem, normalized name) -> {algorithm: first version offering it}
PQ_LIBRARIES: dict[tuple[str, str], dict[str, Any]] = {
    # https://cryptography.io/en/latest/changelog/ - 47.0.0 added ML-KEM and ML-DSA on
    # AWS-LC/BoringSSL only; 48.0.0 added them on OpenSSL 3.5.0+, which the PyPI wheels use.
    ("pypi", "cryptography"): {
        "pq": {"ML-KEM": "48.0.0", "ML-DSA": "48.0.0"},
        "note": "needs an OpenSSL 3.5+, AWS-LC or BoringSSL backend",
        "source": "https://cryptography.io/en/latest/changelog/",
    },
    # https://www.pycryptodome.org/src/changelog - 4.1.0 Crypto.PublicKey.MLDSA,
    # 4.2.0 Crypto.PublicKey.MLKEM and Hybrid, 4.6.0 Crypto.PublicKey.SLHDSA.
    ("pypi", "pycryptodome"): {
        "pq": {"ML-DSA": "4.1.0", "ML-KEM": "4.2.0", "SLH-DSA": "4.6.0"},
        "source": "https://www.pycryptodome.org/src/changelog",
    },
    ("pypi", "pycryptodomex"): {
        "pq": {"ML-DSA": "4.1.0", "ML-KEM": "4.2.0", "SLH-DSA": "4.6.0"},
        "source": "https://www.pycryptodome.org/src/changelog",
    },
    # https://github.com/open-quantum-safe/liboqs-python - Python bindings for liboqs.
    ("pypi", "liboqs-python"): {
        "pq": {"ML-KEM": _ALL, "ML-DSA": _ALL, "SLH-DSA": _ALL},
        "source": "https://github.com/open-quantum-safe/liboqs-python",
    },
    # https://github.com/paulmillr/noble-post-quantum - ML-KEM, ML-DSA, SLH-DSA and hybrids.
    ("npm", "@noble/post-quantum"): {
        "pq": {"ML-KEM": _ALL, "ML-DSA": _ALL, "SLH-DSA": _ALL},
        "source": "https://github.com/paulmillr/noble-post-quantum",
    },
}

# Classical-only crypto libraries. No post-quantum release is recorded here.
CLASSICAL_LIBRARIES: dict[tuple[str, str], str] = {
    ("pypi", "pyopenssl"): "https://www.pyopenssl.org/en/latest/changelog.html",
    ("pypi", "pynacl"): "https://github.com/pyca/pynacl/blob/main/CHANGELOG.rst",
    ("pypi", "ecdsa"): "https://github.com/tlsfuzzer/python-ecdsa",
    ("pypi", "rsa"): "https://github.com/sybrenstuvel/python-rsa",
    ("npm", "node-forge"): "https://github.com/digitalbazaar/forge/blob/main/CHANGELOG.md",
    ("npm", "elliptic"): "https://github.com/indutny/elliptic",
    ("npm", "jsrsasign"): "https://github.com/kjur/jsrsasign",
    ("npm", "tweetnacl"): "https://github.com/dchest/tweetnacl-js",
    # Classical curves only; the same author's post-quantum code is @noble/post-quantum.
    ("npm", "@noble/curves"): "https://github.com/paulmillr/noble-curves",
}


def _key(ecosystem: str, name: str) -> tuple[str, str]:
    eco = (ecosystem or "").strip().lower()
    normalized = name.strip().lower()
    if eco == "pypi":
        normalized = normalized.replace("_", "-").replace(".", "-")
    return eco, normalized


def is_crypto_library(ecosystem: str, name: str) -> bool:
    key = _key(ecosystem, name)
    return key in PQ_LIBRARIES or key in CLASSICAL_LIBRARIES


def library_pq_status(ecosystem: str, name: str, version: Optional[str]) -> Optional[dict[str, Any]]:
    """Post-quantum availability of one resolved library version, or None if it is not a known crypto library.

    ``pq_status`` is ``available`` (some algorithm is offered at this version),
    ``not-in-this-version`` (a later release adds them), ``none-recorded`` (no
    post-quantum release in the table) or ``unknown-version``.
    """
    key = _key(ecosystem, name)
    base = {"ecosystem": key[0], "name": name, "version": version or ""}
    if key in CLASSICAL_LIBRARIES:
        return base | {"pq_status": "none-recorded", "pq_algorithms": [], "source": CLASSICAL_LIBRARIES[key]}
    entry = PQ_LIBRARIES.get(key)
    if entry is None:
        return None
    thresholds: dict[str, str] = entry["pq"]
    out = base | {"source": entry["source"], **({"note": entry["note"]} if "note" in entry else {})}
    if all(first == _ALL for first in thresholds.values()):
        return out | {"pq_status": "available", "pq_algorithms": sorted(thresholds)}
    if not version:
        return out | {"pq_status": "unknown-version", "pq_algorithms": [], "first_pq_versions": dict(thresholds)}
    offered: list[str] = []
    for algorithm, first in thresholds.items():
        order = compare_version_order(version, first, key[0])
        if order is None:
            return out | {"pq_status": "unknown-version", "pq_algorithms": [], "first_pq_versions": dict(thresholds)}
        if order >= 0:
            offered.append(algorithm)
    status = "available" if offered else "not-in-this-version"
    return out | {"pq_status": status, "pq_algorithms": sorted(offered), "first_pq_versions": dict(thresholds)}


def library_inventory(packages: list[Any]) -> list[dict[str, Any]]:
    """Crypto libraries among resolved packages, one row per (ecosystem, name, version)."""
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for pkg in packages:
        status = library_pq_status(
            str(getattr(pkg, "ecosystem", "") or ""), str(getattr(pkg, "name", "") or ""), getattr(pkg, "version", None)
        )
        if status is not None:
            rows.setdefault((status["ecosystem"], status["name"].lower(), status["version"]), status)
    return [rows[key] for key in sorted(rows)]
