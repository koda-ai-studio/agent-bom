"""Signing primitives shared by SBOM, MCP scan and compliance artifacts.

Ed25519 stays the primary signature on every artifact so verifiers that only
know Ed25519 keep working. When an operator also configures an ML-DSA-65 key,
artifacts carry a second, post-quantum signature over the same bytes, and a
verifier holding both public keys can require both
(``AGENT_BOM_REQUIRE_HYBRID_SIGNATURES``).

Key ids are SHA-256 over the SubjectPublicKeyInfo DER encoding for both
algorithms. Verifiers pick the algorithm from the trusted key's type, never
from unsigned artifact metadata.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeAlias

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from agent_bom.core.settings import env_bool

PQSigner = MLDSA65PrivateKey

ED25519 = "Ed25519"
MLDSA65 = "ML-DSA-65"
MLDSA65_SIGNATURE_BYTES = 3309
MAX_ADDITIONAL_SIGNATURES = 4

COMPLIANCE_MLDSA65_ENV = "AGENT_BOM_COMPLIANCE_MLDSA65_PRIVATE_KEY_PEM"
MCP_SCAN_MLDSA65_ENV = "AGENT_BOM_MCP_SCAN_MLDSA65_PRIVATE_KEY_PEM"
REQUIRE_HYBRID_ENV = "AGENT_BOM_REQUIRE_HYBRID_SIGNATURES"

PublicKey: TypeAlias = Ed25519PublicKey | MLDSA65PublicKey


class AttestationSigningError(RuntimeError):
    """Controlled signing configuration failure with no secret-bearing detail."""


class AttestationTrustError(ValueError):
    """Controlled caller trust-policy configuration failure."""


@dataclass(frozen=True, slots=True)
class TrustedEd25519Key:
    key_id: str
    public_key: Ed25519PublicKey


@dataclass(frozen=True, slots=True)
class TrustedMLDSAKey:
    key_id: str
    public_key: MLDSA65PublicKey


class PqTrust(Protocol):
    @property
    def pq_keys(self) -> tuple[TrustedMLDSAKey, ...]:
        raise NotImplementedError

    @property
    def require_hybrid(self) -> bool | None:
        raise NotImplementedError

    def resolve_pq(self, key_id: str) -> MLDSA65PublicKey | None:
        raise NotImplementedError


def public_der(public_key: PublicKey) -> bytes:
    return public_key.public_bytes(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)


def public_pem(public_key: PublicKey) -> str:
    encoded = public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return encoded.decode("ascii")


def public_key_id(public_key: PublicKey) -> str:
    return hashlib.sha256(public_der(public_key)).hexdigest()


def hybrid_signatures_required() -> bool:
    """Operator policy: verifiers must also see a valid ML-DSA-65 signature."""
    return env_bool(REQUIRE_HYBRID_ENV, False, on_invalid="default")


def _load_private_pem(pem: str, invalid: str) -> PrivateKeyTypes:
    try:
        return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (TypeError, ValueError):
        raise AttestationSigningError(invalid) from None


def load_ed25519_private_key(pem: str, *, invalid: str, wrong_type: str) -> Ed25519PrivateKey:
    """Parse an unencrypted PKCS#8 PEM Ed25519 private key or raise a reason code."""
    loaded = _load_private_pem(pem, invalid)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise AttestationSigningError(wrong_type)
    return loaded


def load_mldsa65_signing_key(pem: str | None) -> MLDSA65PrivateKey | None:
    """``None`` when unset; a set-but-unusable key raises instead of silently dropping to Ed25519-only."""
    if not pem:
        return None
    loaded = _load_private_pem(pem, "mldsa65_signing_key_invalid")
    if not isinstance(loaded, MLDSA65PrivateKey):
        raise AttestationSigningError("mldsa65_signing_key_not_mldsa65")
    return loaded


def load_trusted_public_key(pem: str) -> PublicKey:
    """Parse one trusted public key; only Ed25519 and ML-DSA-65 are accepted."""
    try:
        loaded = serialization.load_pem_public_key(str(pem).encode("utf-8"))
    except (TypeError, ValueError):
        raise AttestationTrustError("trusted_public_key_invalid") from None
    if not isinstance(loaded, (Ed25519PublicKey, MLDSA65PublicKey)):
        raise AttestationTrustError("trusted_public_key_not_ed25519")
    return loaded


def parse_trusted_public_keys(
    public_key_pems: Iterable[str], *, max_keys: int
) -> tuple[tuple[TrustedEd25519Key, ...], tuple[TrustedMLDSAKey, ...]]:
    """Split operator-supplied PEMs into Ed25519 and ML-DSA-65 trust, by key type."""
    ed_by_id: dict[str, TrustedEd25519Key] = {}
    pq_by_id: dict[str, TrustedMLDSAKey] = {}
    for pem in public_key_pems:
        loaded = load_trusted_public_key(pem)
        key_id = public_key_id(loaded)
        if isinstance(loaded, MLDSA65PublicKey):
            pq_by_id[key_id] = TrustedMLDSAKey(key_id=key_id, public_key=loaded)
        else:
            existing = ed_by_id.get(key_id)
            if existing is not None and public_der(existing.public_key) != public_der(loaded):
                raise AttestationTrustError("ambiguous_trusted_key_id")
            ed_by_id[key_id] = TrustedEd25519Key(key_id=key_id, public_key=loaded)
        if len(ed_by_id) + len(pq_by_id) > max_keys:
            raise AttestationTrustError("too_many_trusted_public_keys")
    return tuple(ed_by_id[k] for k in sorted(ed_by_id)), tuple(pq_by_id[k] for k in sorted(pq_by_id))


def resolve_key(keys: Iterable[TrustedEd25519Key | TrustedMLDSAKey], key_id: str) -> Any:
    matches = [key.public_key for key in keys if key.key_id == key_id]
    return matches[0] if len(matches) == 1 else None


def validate_pq_policy(
    keys: tuple[TrustedEd25519Key, ...], pq_keys: tuple[TrustedMLDSAKey, ...], require_hybrid: bool | None, *, max_keys: int
) -> None:
    if len(keys) + len(pq_keys) > max_keys:
        raise AttestationTrustError("too_many_trusted_public_keys")
    pq_ids = [key.key_id for key in pq_keys]
    if len(pq_ids) != len(set(pq_ids)) or set(pq_ids) & {key.key_id for key in keys}:
        raise AttestationTrustError("ambiguous_trusted_key_id")
    if require_hybrid and not pq_keys:
        raise AttestationTrustError("trusted_pq_public_key_required")


def _b64(value: Any, max_len: int) -> bytes | None:
    if not isinstance(value, str) or len(value) > max_len:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def verify_ed25519(public_key: Ed25519PublicKey, signature_b64: Any, signed: bytes) -> bool:
    signature = _b64(signature_b64, 128)
    if signature is None or len(signature) != 64:
        return False
    try:
        public_key.verify(signature, signed)
    except InvalidSignature:
        return False
    return True


def _verify_mldsa65_raw(public_key: MLDSA65PublicKey, signature: bytes | None, signed: bytes) -> bool:
    if signature is None or len(signature) != MLDSA65_SIGNATURE_BYTES:
        return False
    try:
        public_key.verify(signature, signed)
    except InvalidSignature:
        return False
    return True


def verify_mldsa65(public_key: MLDSA65PublicKey, signature_b64: Any, signed: bytes) -> bool:
    return _verify_mldsa65_raw(public_key, _b64(signature_b64, 2 * MLDSA65_SIGNATURE_BYTES), signed)


def verify_mldsa65_hex(public_key: MLDSA65PublicKey, signature_hex: Any, signed: bytes) -> bool:
    if not isinstance(signature_hex, str) or len(signature_hex) != 2 * MLDSA65_SIGNATURE_BYTES:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    return _verify_mldsa65_raw(public_key, signature, signed)


# --- DSSE envelope extension -------------------------------------------------
#
# DSSE allows several signatures, but agent-bom verifiers released before this
# change reject any envelope whose ``signatures`` list is not exactly one
# ``{keyid, sig}`` entry, and any ``_agentBom.algorithm`` key. They ignore other
# ``_agentBom`` keys, so the signer list and the ML-DSA signature live there.


def envelope_metadata(schema_version: str, *, primary_key_id: str, pq_key: PQSigner | None, signed: bytes) -> dict[str, Any]:
    signers: list[dict[str, str]] = [{"keyid": primary_key_id, "algorithm": ED25519}]
    metadata: dict[str, Any] = {"schemaVersion": schema_version, "signers": signers}
    if pq_key is not None:
        pq_key_id = public_key_id(pq_key.public_key())
        signers.append({"keyid": pq_key_id, "algorithm": MLDSA65})
        metadata["additionalSignatures"] = [
            {"keyid": pq_key_id, "algorithm": MLDSA65, "sig": base64.b64encode(pq_key.sign(signed)).decode("ascii")}
        ]
    return metadata


def _signers_valid(signers: Any, primary_key_id: str) -> bool:
    if signers is None:
        return True
    if not isinstance(signers, list) or not 1 <= len(signers) <= 1 + MAX_ADDITIONAL_SIGNATURES:
        return False
    for index, entry in enumerate(signers):
        if not isinstance(entry, Mapping) or set(entry) != {"keyid", "algorithm"}:
            return False
        expected = (primary_key_id, ED25519) if index == 0 else (entry.get("keyid"), MLDSA65)
        if (entry.get("keyid"), entry.get("algorithm")) != expected:
            return False
    return True


def check_envelope_pq(
    metadata: Mapping[str, Any],
    *,
    primary_key_id: str,
    signed: bytes,
    resolve_pq: Callable[[str], MLDSA65PublicKey | None],
    has_pq_trust: bool,
    require: bool,
) -> tuple[str, str | None, str]:
    """Check the ML-DSA companion signature of a DSSE envelope.

    Returns ``(reason, verified_pq_key_id, check)``; an empty reason means the
    envelope passes the post-quantum part of the policy.
    """
    if not _signers_valid(metadata.get("signers"), primary_key_id):
        return "signer_metadata_invalid", None, "pq_signature=FAIL"
    extras = metadata.get("additionalSignatures", [])
    if not isinstance(extras, list) or len(extras) > MAX_ADDITIONAL_SIGNATURES:
        return "additional_signatures_invalid", None, "pq_signature=FAIL"
    verified: str | None = None
    for entry in extras:
        if not isinstance(entry, Mapping) or set(entry) != {"keyid", "algorithm", "sig"} or entry.get("algorithm") != MLDSA65:
            return "additional_signatures_invalid", None, "pq_signature=FAIL"
        key_id = entry.get("keyid")
        public_key = resolve_pq(key_id) if isinstance(key_id, str) else None
        if public_key is None:
            continue
        if not verify_mldsa65(public_key, entry.get("sig"), signed):
            return "pq_signature_invalid", None, "pq_signature=FAIL"
        verified = str(key_id)
    if verified is not None:
        return "", verified, "pq_signature=ok"
    if require:
        return "pq_signature_required", None, "pq_signature=missing"
    return "", None, "pq_signature=untrusted" if extras else "pq_signature=absent"


def envelope_pq_outcome(
    metadata: Mapping[str, Any], *, primary_key_id: str, signed: bytes, policy: PqTrust, checks: list[str]
) -> tuple[str, list[str], str | None]:
    """``(reason, algorithms_verified, pq_key_id)`` for a DSSE envelope under ``policy``; appends the check."""
    reason, pq_key_id, check = check_envelope_pq(
        metadata,
        primary_key_id=primary_key_id,
        signed=signed,
        resolve_pq=policy.resolve_pq,
        has_pq_trust=bool(policy.pq_keys),
        require=bool(policy.require_hybrid),
    )
    checks.append(check)
    return reason, [ED25519, MLDSA65] if pq_key_id else [ED25519], pq_key_id


def verify_detached_pq(detached: Mapping[str, Any], *, signed: bytes, policy: PqTrust, checks: list[str]) -> tuple[bool, str]:
    """Check the ML-DSA companion in a detached ``.sig`` file (fields ``algorithm``/``keyId``/``signature``)."""
    extras = detached.get("additionalSignatures", [])
    if not isinstance(extras, list) or len(extras) > MAX_ADDITIONAL_SIGNATURES:
        return False, "detached_signature_invalid"
    verified = False
    for entry in extras:
        if not isinstance(entry, Mapping) or set(entry) != {"algorithm", "keyId", "signature"} or entry.get("algorithm") != MLDSA65:
            return False, "detached_signature_invalid"
        key_id = entry.get("keyId")
        pq_key = policy.resolve_pq(key_id) if isinstance(key_id, str) else None
        if pq_key is None:
            continue
        if not verify_mldsa65(pq_key, entry.get("signature"), signed):
            checks.append("detached_pq_signature=FAIL")
            return False, "detached_pq_signature_invalid"
        verified = True
    if verified:
        checks.append("detached_pq_signature=ok")
    elif policy.require_hybrid:
        checks.append("detached_pq_signature=missing")
        return False, "detached_pq_signature_required"
    return True, ""
