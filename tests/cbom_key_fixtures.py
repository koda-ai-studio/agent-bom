"""Key files for the CBOM corpus, generated at test time so no private key is ever committed."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

_PEM = serialization.Encoding.PEM
_PKCS8 = serialization.PrivateFormat.PKCS8
_SPKI = serialization.PublicFormat.SubjectPublicKeyInfo


def _certificate() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "corpus.invalid")])
    now = dt.datetime.now(dt.timezone.utc)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
    builder = builder.serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
    return builder.sign(key, hashes.SHA256()).public_bytes(_PEM)


def key_bytes(kind: str) -> bytes:
    if kind == "ed25519-private":
        return ed25519.Ed25519PrivateKey.generate().private_bytes(_PEM, _PKCS8, serialization.NoEncryption())
    if kind == "ed25519-private-encrypted":
        encryption = serialization.BestAvailableEncryption(b"corpus-only")
        return ed25519.Ed25519PrivateKey.generate().private_bytes(_PEM, _PKCS8, encryption)
    if kind == "mldsa65-private":
        return mldsa.MLDSA65PrivateKey.generate().private_bytes(_PEM, _PKCS8, serialization.NoEncryption())
    if kind.startswith("rsa") and kind.endswith("-public"):
        size = int(kind[3:].removesuffix("-public"))
        return rsa.generate_private_key(public_exponent=65537, key_size=size).public_key().public_bytes(_PEM, _SPKI)
    if kind == "p256-certificate":
        return _certificate()
    raise ValueError(f"unknown corpus key kind {kind!r}")


def write_generated_keys(root: Path, spec: list[dict[str, str]]) -> None:
    for entry in spec:
        target = root / entry["file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(key_bytes(entry["kind"]))
