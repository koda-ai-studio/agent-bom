"""Quantum-readiness classification, kept separate from CVE severity.

Classes:

* ``weak-now`` - broken or below today's minimums: MD5, SHA-1 used for
  security, DES/3DES/RC4/MD4, RSA/DSA/DH under 2048 bits, ECB mode, a static
  IV, SSLv2/SSLv3/TLS 1.0/1.1, or a certificate signed with MD5/SHA-1.
* ``vulnerable-to-quantum`` - sound today, but broken by Shor's algorithm on a
  large quantum computer: RSA, DSA, DH, and every elliptic-curve scheme
  (ECDSA, ECDH, Ed25519/Ed448, X25519/X448).
* ``pq-ready`` - a NIST post-quantum algorithm: ML-KEM (FIPS 203), ML-DSA
  (FIPS 204), SLH-DSA (FIPS 205).
* ``hybrid`` - a classical and a post-quantum algorithm combined, such as
  X25519 + ML-KEM-768.
* ``not-affected`` - symmetric ciphers and hashes at current strength.
* ``non-security-use`` - MD5/SHA-1 the code marks ``usedforsecurity=False``.

``weak-now`` wins over ``vulnerable-to-quantum``: an RSA-1024 key is reported
as weak now, with the quantum exposure kept as a second reason.
"""

from __future__ import annotations

from agent_bom.cbom.models import CryptoAsset

WEAK_NOW = "weak-now"
QUANTUM_VULNERABLE = "vulnerable-to-quantum"
PQ_READY = "pq-ready"
HYBRID = "hybrid"
NOT_AFFECTED = "not-affected"
NON_SECURITY_USE = "non-security-use"

FINDING_CLASSES = frozenset({WEAK_NOW, QUANTUM_VULNERABLE})
INFORMATIONAL_CLASSES = frozenset({PQ_READY, HYBRID})

QUANTUM_VULNERABLE_ALGORITHMS = frozenset({"RSA", "DSA", "DH", "EC", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448"})
PQ_ALGORITHMS = frozenset({"ML-KEM", "ML-DSA", "SLH-DSA"})
_BROKEN_ALGORITHMS = {
    "MD5": "MD5 is collision-broken",
    "MD4": "MD4 is broken",
    "DES": "DES has a 56-bit key",
    "3DES": "3DES has a 64-bit block and is withdrawn by NIST SP 800-131A Rev. 2",
    "RC4": "RC4 keystream biases are exploitable",
    "RC2": "RC2 is obsolete",
}
_WEAK_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"})
_MIN_FACTORING_BITS = 2048


def classify(asset: CryptoAsset) -> CryptoAsset:
    """Set ``classification`` and ``reasons`` on *asset* and return it."""
    weak = _weak_reasons(asset)
    quantum = _quantum_reason(asset)
    if "+" in asset.algorithm and any(pq in asset.algorithm for pq in PQ_ALGORITHMS):
        asset.classification, asset.reasons = HYBRID, ["classical and post-quantum algorithms combined"]
    elif weak:
        asset.classification, asset.reasons = WEAK_NOW, weak + ([quantum] if quantum else [])
    elif asset.non_security_use and asset.algorithm in {"MD5", "SHA-1"}:
        asset.classification, asset.reasons = NON_SECURITY_USE, [asset.non_security_reason or "marked usedforsecurity=False"]
    elif quantum:
        asset.classification, asset.reasons = QUANTUM_VULNERABLE, [quantum]
    elif asset.algorithm in PQ_ALGORITHMS:
        asset.classification, asset.reasons = PQ_READY, [f"{asset.algorithm} is a NIST post-quantum standard"]
    else:
        asset.classification, asset.reasons = NOT_AFFECTED, []
    return asset


# RFC 6455 section 1.3: the WebSocket accept key is SHA-1 over the client key and this GUID.
_WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def mark_protocol_mandated(assets: list[CryptoAsset], source: str) -> None:
    """Flag digests a protocol requires and that carry no security property (the WebSocket handshake)."""
    lines = source.splitlines()
    for asset in assets:
        if asset.algorithm != "SHA-1" or not asset.line or asset.line > len(lines):
            continue
        if _WEBSOCKET_GUID in lines[asset.line - 1]:
            asset.non_security_use = True
            asset.non_security_reason = "WebSocket handshake digest mandated by RFC 6455"


def _weak_reasons(asset: CryptoAsset) -> list[str]:
    reasons: list[str] = []
    if asset.non_security_use and asset.algorithm in {"MD5", "SHA-1"}:
        return reasons
    if asset.algorithm in _BROKEN_ALGORITHMS:
        reasons.append(_BROKEN_ALGORITHMS[asset.algorithm])
    if asset.algorithm == "SHA-1" and not asset.non_security_use:
        reasons.append("SHA-1 is collision-broken for signatures and integrity")
    if asset.algorithm in {"RSA", "DSA", "DH"} and asset.key_size is not None and asset.key_size < _MIN_FACTORING_BITS:
        reasons.append(f"{asset.algorithm} key size {asset.key_size} is under {_MIN_FACTORING_BITS} bits")
    if asset.mode == "ecb":
        reasons.append("ECB mode leaks plaintext patterns")
    if asset.static_iv:
        reasons.append("IV or nonce is a constant in source")
    if asset.asset_type == "protocol" and asset.algorithm in _WEAK_PROTOCOLS:
        reasons.append(f"{asset.algorithm} is deprecated (RFC 8996 / RFC 7568)")
    signature_hash = (asset.certificate or {}).get("signature_hash")
    if signature_hash in {"MD5", "SHA-1"}:
        reasons.append(f"certificate is signed with {signature_hash}")
    return reasons


def weak_severity(asset: CryptoAsset) -> str:
    """``high`` for broken primitives, short keys and weak signature hashes; ``medium`` for ECB, static IVs and old TLS."""
    if asset.algorithm in _BROKEN_ALGORITHMS or asset.algorithm == "SHA-1":
        return "high"
    if asset.algorithm in {"RSA", "DSA", "DH"} and asset.key_size is not None and asset.key_size < _MIN_FACTORING_BITS:
        return "high"
    if (asset.certificate or {}).get("signature_hash") in {"MD5", "SHA-1"}:
        return "high"
    return "medium"


def _quantum_reason(asset: CryptoAsset) -> str:
    if asset.algorithm in QUANTUM_VULNERABLE_ALGORITHMS:
        return f"{asset.algorithm} is breakable by Shor's algorithm on a large quantum computer"
    return ""
