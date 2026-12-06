"""Algorithm families: the grouping the Crypto lane filters and counts by.

Every algorithm name a detector emits maps to exactly one family, so the
family counts of the crypto summary always add up to its total. Families:

* ``rsa`` - RSA in any role (encryption, signatures, certificates)
* ``ecc`` - elliptic-curve schemes: ECDSA, ECDH, Ed25519/Ed448, X25519/X448
* ``dh`` - finite-field Diffie-Hellman
* ``dsa`` - finite-field DSA
* ``hash`` - digests (MD5, SHA-1, SHA-2/3, BLAKE2)
* ``symmetric`` - block and stream ciphers (AES, 3DES, DES, RC4, ChaCha20)
* ``pq`` - NIST post-quantum algorithms and classical+post-quantum hybrids
* ``protocol`` - SSL/TLS protocol versions
* ``other`` - anything else, including keys whose algorithm is unreadable
"""

from __future__ import annotations

from typing import Literal

CryptoFamily = Literal["rsa", "ecc", "dh", "dsa", "hash", "symmetric", "pq", "protocol", "other"]
CRYPTO_FAMILIES: tuple[CryptoFamily, ...] = ("rsa", "ecc", "dh", "dsa", "hash", "symmetric", "pq", "protocol", "other")
CryptoClass = Literal["weak-now", "vulnerable-to-quantum"]
CRYPTO_FINDING_CLASSES: tuple[CryptoClass, ...] = ("weak-now", "vulnerable-to-quantum")

_EXACT: dict[str, CryptoFamily] = {
    "RSA": "rsa",
    "EC": "ecc",
    "ECDSA": "ecc",
    "ECDH": "ecc",
    "Ed25519": "ecc",
    "Ed448": "ecc",
    "X25519": "ecc",
    "X448": "ecc",
    "DH": "dh",
    "DSA": "dsa",
    "AES": "symmetric",
    "DES": "symmetric",
    "3DES": "symmetric",
    "RC4": "symmetric",
    "RC2": "symmetric",
    "ChaCha20": "symmetric",
    "Camellia": "symmetric",
    "Blowfish": "symmetric",
    "block-cipher": "symmetric",
}
_HASH_PREFIXES = ("MD4", "MD5", "SHA", "BLAKE2")
_PQ_PREFIXES = ("ML-KEM", "ML-DSA", "SLH-DSA")


def algorithm_family(algorithm: object) -> CryptoFamily:
    """The one family *algorithm* belongs to; ``other`` when it is unknown."""
    name = str(algorithm or "").strip()
    if name in _EXACT:
        return _EXACT[name]
    if name.startswith(_PQ_PREFIXES):
        return "pq"
    if name.startswith(_HASH_PREFIXES):
        return "hash"
    if name.startswith(("SSL", "TLS")):
        return "protocol"
    return "other"


CryptoAssetClass = Literal["weak-now", "vulnerable-to-quantum", "hybrid", "pq-ready", "not-affected", "non-security-use"]
