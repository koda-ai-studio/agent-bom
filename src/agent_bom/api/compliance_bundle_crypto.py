"""Canonical forms and key-pinned verification for signed compliance bundles.

A bundle embeds ``signature`` (Ed25519 or HMAC-SHA256 over the body without
``signature``) and, when hybrid signing is configured, ``signature_pq``
(ML-DSA-65 over the body without ``signature`` and ``signature_pq``). Ed25519
signs last, so it also covers ``signature_pq`` and the canonical form a
pre-hybrid verifier rebuilds is unchanged.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from agent_bom.evidence.hybrid_signing import (
    ED25519,
    MLDSA65,
    AttestationTrustError,
    load_trusted_public_key,
    public_der,
    public_pem,
    verify_mldsa65_hex,
)

SIGNATURE_FIELD: Final[str] = "signature"
PQ_SIGNATURE_FIELD: Final[str] = "signature_pq"


@dataclass(frozen=True)
class SignatureResult:
    """Signing output passed back to the route handler."""

    algorithm: str  # "HMAC-SHA256" or "Ed25519"
    signature_hex: str  # hex string; for Ed25519 this is the hex of the raw 64-byte sig
    key_id: str | None  # sha256 prefix of public key (Ed25519 only)
    public_key_pem: str | None  # only set for Ed25519
    pq_algorithm: str | None = None  # "ML-DSA-65" when hybrid signing is active
    pq_signature_hex: str | None = None
    pq_key_id: str | None = None

    def additional_signatures(self) -> list[dict[str, str]]:
        if self.pq_signature_hex is None or self.pq_algorithm is None or self.pq_key_id is None:
            return []
        return [{"algorithm": self.pq_algorithm, "key_id": self.pq_key_id, "signature_hex": self.pq_signature_hex}]


class MLDSASigner:
    """ML-DSA-65 companion signer; key id uses the same 16-hex scheme as Ed25519 here."""

    def __init__(self, private_key: MLDSA65PrivateKey) -> None:
        self._private_key = private_key
        self.key_id: str = hashlib.sha256(public_der(private_key.public_key())).hexdigest()[:16]
        self.public_key_pem: str = public_pem(private_key.public_key())

    def sign_hex(self, payload: bytes) -> str:
        return self._private_key.sign(payload).hex()


class Ed25519Signer:
    """Lazy-loaded Ed25519 signer. Raises if the env var is malformed."""

    def __init__(self, pem: str) -> None:
        loaded = serialization.load_pem_private_key(pem.encode(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM is not an Ed25519 key")
        self._private_key = loaded
        public_bytes: bytes = loaded.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._key_id: str = hashlib.sha256(public_bytes).hexdigest()[:16]
        pem_bytes: bytes = loaded.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._public_pem: str = pem_bytes.decode()

    def sign(self, payload: bytes) -> SignatureResult:
        return SignatureResult(
            algorithm="Ed25519",
            signature_hex=self._private_key.sign(payload).hex(),
            key_id=self._key_id,
            public_key_pem=self._public_pem,
        )

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    @property
    def public_key_pem(self) -> str:
        return self._public_pem

    @property
    def key_id(self) -> str:
        return self._key_id


def canonical_bundle_payload(body: Mapping[str, object]) -> bytes:
    """Return the exact bytes a compliance bundle's signature covers.

    The bundle EMBEDS its signature in ``body["signature"]`` so a saved file is
    verifiable on its own — the header alone is lost the moment an operator runs
    ``curl -o bundle.json``. The signature obviously cannot cover itself, so the
    canonical form is the body with that one field removed, serialized as
    ``json.dumps(..., sort_keys=True)``. This is the canonical form for BOTH the
    ``json`` and ``jsonl`` renderings, so either saved artifact verifies the same
    way.
    """
    unsigned = {key: value for key, value in body.items() if key != SIGNATURE_FIELD}
    return json.dumps(unsigned, sort_keys=True).encode()


def pq_canonical_bundle_payload(body: Mapping[str, object]) -> bytes:
    """Bytes the ML-DSA-65 signature covers: the body without either signature."""
    unsigned = {key: value for key, value in body.items() if key not in {SIGNATURE_FIELD, PQ_SIGNATURE_FIELD}}
    return json.dumps(unsigned, sort_keys=True).encode()


def verify_ed25519_pem(pem: str, payload: bytes, signature_hex: str) -> bool:
    """Verify ``signature_hex`` over ``payload`` against one PEM public key."""
    try:
        raw = bytes.fromhex(signature_hex)
        key = serialization.load_pem_public_key(pem.encode())
    except (ValueError, TypeError):
        return False
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(raw, payload)
    except InvalidSignature:
        return False
    return True


def verify_hmac_with_secret(secret: str, payload: bytes, signature_hex: str) -> bool:
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex)


def _split_trusted_pems(pems: Sequence[str]) -> tuple[list[str], list[MLDSA65PublicKey]]:
    ed_pems: list[str] = []
    pq_keys: list[MLDSA65PublicKey] = []
    for pem in pems:
        try:
            key = load_trusted_public_key(pem)
        except AttestationTrustError:
            continue
        if isinstance(key, MLDSA65PublicKey):
            pq_keys.append(key)
        else:
            ed_pems.append(pem)
    return ed_pems, pq_keys


def _check_pq(body: Mapping[str, object], pq_keys: Sequence[MLDSA65PublicKey], require: bool) -> tuple[str, bool]:
    """Return ``(failure_reason, verified)`` for the bundle's ML-DSA-65 signature."""
    signature_pq = body.get(PQ_SIGNATURE_FIELD)
    if signature_pq is not None and pq_keys:
        if body.get("signature_pq_algorithm") != MLDSA65:
            return "pq_signature_invalid", False
        payload = pq_canonical_bundle_payload(body)
        if any(verify_mldsa65_hex(key, signature_pq, payload) for key in pq_keys):
            return "", True
        return "pq_signature_invalid", False
    if require:
        return "pq_signature_required", False
    return "", False


def verify_with_trusted_keys(
    body: Mapping[str, object], signature: str, trusted_public_key_pems: Sequence[str], *, require: bool
) -> tuple[bool, str, list[str]]:
    """Ed25519 always; ML-DSA-65 when trusted and present, or always under ``require``."""
    ed_pems, pq_keys = _split_trusted_pems(trusted_public_key_pems)
    payload = canonical_bundle_payload(body)
    if not any(verify_ed25519_pem(pem, payload, signature) for pem in ed_pems):
        return False, "signature_mismatch", []
    pq_reason, pq_ok = _check_pq(body, pq_keys, require)
    if pq_reason:
        return False, pq_reason, [ED25519]
    return True, "verified", [ED25519, MLDSA65] if pq_ok else [ED25519]
