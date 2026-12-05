"""Compliance evidence bundle signing.

Two signing modes:

- **HMAC-SHA256 (default)** — tamper-evident. Verifier needs the shared
  secret. Good for internal review; not suitable for handing to an external
  auditor because the secret must also be shared.
- **Ed25519 (opt-in)** — asymmetric. Verifier needs only the public key,
  which is safe to distribute. Meets the SOC 2 / ISO / PCI expectation that
  evidence can be independently verified by a third party without receiving
  key material that could forge new bundles.

Activation:
- Set ``AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM`` to a PEM-encoded
  Ed25519 private key (32-byte seed or OpenSSH/PKCS#8 PEM). When present,
  the evidence bundle is signed with Ed25519 and the response exposes the
  algorithm, a stable ``key_id`` (SHA-256 of the DER public key, first 16
  hex chars), and the public key is also retrievable at
  ``GET /v1/compliance/verification-key`` for offline verification.
- When unset, falls back to HMAC-SHA256 using ``AGENT_BOM_AUDIT_HMAC_KEY``
  (existing behavior). No change for existing deployments.

Key rotation is explicit: rotate by swapping the env var and redeploying.
Old bundles remain verifiable against the old public key (which auditors
should retain). The ``key_id`` in the bundle tells verifiers which key to
use.

Hybrid post-quantum signing (opt-in, needs Ed25519 active; an ML-DSA key
without a usable Ed25519 key stops API startup):
- Set ``AGENT_BOM_COMPLIANCE_MLDSA65_PRIVATE_KEY_PEM`` (or ``_FILE``) to an
  ML-DSA-65 PKCS#8 PEM. Bundles then also carry ``signature_pq`` (ML-DSA-65
  over the body without ``signature`` and ``signature_pq``) plus its
  algorithm, key id and public key. Ed25519 still signs the body without
  ``signature`` only, so it covers ``signature_pq`` and pre-hybrid verifiers
  are unaffected. ``AGENT_BOM_REQUIRE_HYBRID_SIGNATURES`` makes verifiers
  demand both.
"""

from __future__ import annotations

import hmac
import logging
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final

from agent_bom.api.compliance_bundle_crypto import PQ_SIGNATURE_FIELD as PQ_SIGNATURE_FIELD
from agent_bom.api.compliance_bundle_crypto import SIGNATURE_FIELD as SIGNATURE_FIELD
from agent_bom.api.compliance_bundle_crypto import Ed25519Signer as _Ed25519Signer
from agent_bom.api.compliance_bundle_crypto import MLDSASigner as _MLDSASigner
from agent_bom.api.compliance_bundle_crypto import SignatureResult as SignatureResult
from agent_bom.api.compliance_bundle_crypto import canonical_bundle_payload as canonical_bundle_payload
from agent_bom.api.compliance_bundle_crypto import pq_canonical_bundle_payload as pq_canonical_bundle_payload
from agent_bom.api.compliance_bundle_crypto import verify_hmac_with_secret, verify_with_trusted_keys
from agent_bom.api.secret_source import resolve_secret, secret_is_configured
from agent_bom.core.settings import env_int, env_raw
from agent_bom.evidence.hybrid_signing import (
    COMPLIANCE_MLDSA65_ENV,
    ED25519,
    MLDSA65,
    AttestationSigningError,
    hybrid_signatures_required,
    load_mldsa65_signing_key,
)
from agent_bom.security import sanitize_text

logger = logging.getLogger(__name__)

_ED25519_ENV_VAR: Final[str] = "AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM"


_signer_cache: _Ed25519Signer | None = None
_signer_init_error: str | None = None
_pq_signer_cache: _MLDSASigner | None = None
_pq_signer_init_error: str | None = None


def _env_int(name: str) -> int | None:
    return env_int(name, None, minimum=0, on_invalid="default")


def _describe_rotation_posture() -> dict[str, object]:
    rotation_days = _env_int("AGENT_BOM_COMPLIANCE_SIGNING_ROTATION_DAYS")
    max_age_days = _env_int("AGENT_BOM_COMPLIANCE_SIGNING_MAX_AGE_DAYS")
    raw_last_rotated = (os.environ.get("AGENT_BOM_COMPLIANCE_SIGNING_LAST_ROTATED") or "").strip()

    if not raw_last_rotated:
        return {
            "rotation_tracking_supported": True,
            "rotation_tracking_status": "supported",
            "rotation_status": "unknown_age",
            "rotation_method": "env_swap_and_restart",
            "rotation_days": rotation_days,
            "max_age_days": max_age_days,
            "last_rotated": None,
            "age_days": None,
            "rotation_message": (
                "Compliance signing is configured but AGENT_BOM_COMPLIANCE_SIGNING_LAST_ROTATED is unset. "
                "Record an ISO-8601 rotation timestamp to expose key age in operator surfaces."
            ),
        }

    try:
        rotated = datetime.fromisoformat(raw_last_rotated)
    except ValueError:
        return {
            "rotation_tracking_supported": True,
            "rotation_tracking_status": "supported",
            "rotation_status": "unknown_age",
            "rotation_method": "env_swap_and_restart",
            "rotation_days": rotation_days,
            "max_age_days": max_age_days,
            "last_rotated": raw_last_rotated,
            "age_days": None,
            "rotation_message": (
                "AGENT_BOM_COMPLIANCE_SIGNING_LAST_ROTATED is set but is not a valid ISO-8601 timestamp. "
                "Use a value like '2026-04-17T00:00:00+00:00'."
            ),
        }

    if rotated.tzinfo is None:
        rotated = rotated.replace(tzinfo=timezone.utc)
    age_days = max(0, int((datetime.now(timezone.utc) - rotated).total_seconds() // 86400))

    if max_age_days is not None and age_days >= max_age_days:
        status = "max_age_exceeded"
        message = (
            f"Compliance signing key is {age_days} days old, exceeding the configured maximum ({max_age_days} days). "
            "Rotate the signing key, redeploy, and update the recorded rotation timestamp."
        )
    elif rotation_days is not None and age_days >= rotation_days:
        status = "rotation_due"
        message = f"Compliance signing key is {age_days} days old, past the configured rotation interval ({rotation_days} days)."
    else:
        status = "ok"
        if rotation_days is not None:
            message = f"Compliance signing key is {age_days} days old; configured rotation interval is {rotation_days} days."
        else:
            message = f"Compliance signing key is {age_days} days old. No explicit rotation interval is configured."

    return {
        "rotation_tracking_supported": True,
        "rotation_tracking_status": "supported",
        "rotation_status": status,
        "rotation_method": "env_swap_and_restart",
        "rotation_days": rotation_days,
        "max_age_days": max_age_days,
        "last_rotated": rotated.isoformat(),
        "age_days": age_days,
        "rotation_message": message,
    }


def _load_ed25519_signer() -> _Ed25519Signer | None:
    """Return the process-wide Ed25519 signer, or None when asymmetric signing is off."""
    global _signer_cache, _signer_init_error
    if _signer_cache is not None:
        return _signer_cache
    pem = resolve_secret(_ED25519_ENV_VAR)
    if not pem:
        return None
    if _signer_init_error is not None:
        return None
    try:
        _signer_cache = _Ed25519Signer(pem)
        logger.info("compliance evidence signing: Ed25519 enabled (key_id=%s)", _signer_cache.key_id)
        return _signer_cache
    except Exception as exc:  # pragma: no cover — exercised via tests with bad PEM
        _signer_init_error = str(exc)
        logger.error(
            "AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM is set but could not be parsed: %s — falling back to HMAC",
            sanitize_text(exc),
        )
        return None


def _load_pq_signer() -> _MLDSASigner | None:
    """Return the ML-DSA-65 companion signer, or None.

    Only active next to Ed25519: an HMAC deployment has no public verification
    story for a lone post-quantum key. A configured but unusable key is logged
    by reason code (never key material) and leaves bundles Ed25519-only, which
    a strict verifier then rejects.
    """
    global _pq_signer_cache, _pq_signer_init_error
    if _load_ed25519_signer() is None:
        return None
    if _pq_signer_cache is not None:
        return _pq_signer_cache
    if _pq_signer_init_error is not None:
        return None
    try:
        private_key = load_mldsa65_signing_key(resolve_secret(COMPLIANCE_MLDSA65_ENV))
    except (AttestationSigningError, OSError, ValueError) as exc:
        _pq_signer_init_error = "mldsa65_signing_key_invalid" if not isinstance(exc, AttestationSigningError) else str(exc)
        logger.error("%s is set but unusable (%s); compliance bundles stay Ed25519-only", COMPLIANCE_MLDSA65_ENV, _pq_signer_init_error)
        return None
    if private_key is None:
        return None
    _pq_signer_cache = _MLDSASigner(private_key)
    logger.info("compliance evidence signing: ML-DSA-65 companion enabled (key_id=%s)", _pq_signer_cache.key_id)
    return _pq_signer_cache


class ComplianceSigningConfigError(RuntimeError):
    """The compliance signing keys are configured in a combination that cannot sign as intended."""


def validate_compliance_signing_config() -> None:
    """Fail closed when an ML-DSA-65 key is configured without a usable Ed25519 key.

    The post-quantum key only signs next to Ed25519, so on its own it would be
    ignored and bundles would silently ship without it.
    """
    pq_configured = secret_is_configured(COMPLIANCE_MLDSA65_ENV) or bool((env_raw(f"{COMPLIANCE_MLDSA65_ENV}_FILE") or "").strip())
    if pq_configured and _load_ed25519_signer() is None:
        raise ComplianceSigningConfigError(
            f"{COMPLIANCE_MLDSA65_ENV} is set but {_ED25519_ENV_VAR} is unset or unusable; ML-DSA-65 compliance "
            f"signatures are only produced next to Ed25519. Set a valid {_ED25519_ENV_VAR} or unset {COMPLIANCE_MLDSA65_ENV}."
        )


def reset_signer_cache_for_tests() -> None:
    """Drop the process-wide signers — used by tests that rotate keys."""
    global _signer_cache, _signer_init_error, _pq_signer_cache, _pq_signer_init_error
    _signer_cache = None
    _signer_init_error = None
    _pq_signer_cache = None
    _pq_signer_init_error = None


def describe_current_signer() -> tuple[str, str | None, str | None]:
    """Return ``(algorithm, key_id, public_key_pem)`` for the active signer.

    Reports the signer's identity only. Surfaces that publish signer facts to
    an auditor want :func:`describe_signer_disclosure` instead — this cannot
    tell a configured HMAC key from a per-process one, so on its own it made
    an unverifiable deployment look identical to a verifiable one.
    """
    signer = _load_ed25519_signer()
    if signer is not None:
        return "Ed25519", signer.key_id, signer.public_key_pem
    return "HMAC-SHA256", None, None


VERIFIABLE_PUBLIC_KEY: Final[str] = "verifiable_public_key"
VERIFIABLE_SHARED_SECRET: Final[str] = "verifiable_shared_secret"
UNVERIFIABLE_EPHEMERAL_KEY: Final[str] = "unverifiable_ephemeral_key"

_ED25519_GUIDANCE: Final[str] = (
    "Retrieve this key over TLS once, pin the key_id, and use it to verify "
    "every compliance bundle signed with Ed25519. Rotate by updating "
    "AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM and re-fetching."
)
_SHARED_SECRET_GUIDANCE: Final[str] = (
    "Bundles are signed with the shared secret in AGENT_BOM_AUDIT_HMAC_KEY, which the operator must hand to each "
    "verifier over a trusted channel. Anyone holding that secret can also forge a bundle, so it is not safe to give "
    "an external auditor — set AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM for asymmetric, auditor-distributable signing."
)
_EPHEMERAL_GUIDANCE: Final[str] = (
    "This deployment signs with a per-process HMAC key generated at startup that never leaves the process. There is "
    "no key to distribute, and bundles it signs cannot be verified by anyone — including this deployment after a restart."
)
_EPHEMERAL_REMEDIATION: Final[str] = (
    "Set AGENT_BOM_AUDIT_HMAC_KEY (or AGENT_BOM_AUDIT_HMAC_KEY_FILE) to a persistent secret so signatures survive a "
    "restart, or — for evidence an external auditor can verify without holding forgeable key material — set "
    "AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM to an Ed25519 private key. Re-export any bundle already issued: "
    "the key that signed it is gone."
)


@dataclass(frozen=True)
class SignerDisclosure:
    """Whether the active signer produces bundles anyone can actually verify.

    ``describe_current_signer`` only sees the algorithm name, so an ephemeral
    per-process HMAC key was indistinguishable from a configured one — both
    stamped ``HMAC-SHA256``. This carries the persistence fact alongside the
    algorithm so the bundle and the verification-key endpoint can say which
    deployment produced it.
    """

    algorithm: str
    key_id: str | None
    public_key_pem: str | None
    signature_verifiable: bool
    persists_across_restart: bool
    verification_status: str
    verification_guidance: str
    remediation: str | None
    additional_keys: list[dict[str, str]] = field(default_factory=list)

    def as_bundle_field(self) -> dict[str, object]:
        """The disclosure as it is embedded in the signed bundle body."""
        return {
            "signature_verifiable": self.signature_verifiable,
            "persists_across_restart": self.persists_across_restart,
            "verification_status": self.verification_status,
            "verification_guidance": self.verification_guidance,
            "remediation": self.remediation,
        }


def describe_signer_disclosure() -> SignerDisclosure:
    """Return the verifiability disclosure for the active signer.

    Built from :func:`describe_signing_posture`, which is the only function
    here that can see whether the HMAC secret survives a restart.
    """
    posture = describe_signing_posture()
    algorithm = str(posture["algorithm"])
    key_id = posture["key_id"]
    persists = bool(posture["persists_across_restart"])

    if algorithm == "Ed25519":
        pq_signer = _load_pq_signer()
        additional = (
            [{"algorithm": MLDSA65, "key_id": pq_signer.key_id, "public_key_pem": pq_signer.public_key_pem}]
            if pq_signer is not None
            else []
        )
        return SignerDisclosure(
            algorithm=algorithm,
            key_id=str(key_id) if key_id is not None else None,
            public_key_pem=current_public_key_pem(),
            signature_verifiable=True,
            persists_across_restart=True,
            verification_status=VERIFIABLE_PUBLIC_KEY,
            verification_guidance=_ED25519_GUIDANCE,
            remediation=None,
            additional_keys=additional,
        )
    if persists:
        return SignerDisclosure(
            algorithm=algorithm,
            key_id=None,
            public_key_pem=None,
            signature_verifiable=True,
            persists_across_restart=True,
            verification_status=VERIFIABLE_SHARED_SECRET,
            verification_guidance=_SHARED_SECRET_GUIDANCE,
            remediation=None,
        )
    return SignerDisclosure(
        algorithm=algorithm,
        key_id=None,
        public_key_pem=None,
        signature_verifiable=False,
        persists_across_restart=False,
        verification_status=UNVERIFIABLE_EPHEMERAL_KEY,
        verification_guidance=_EPHEMERAL_GUIDANCE,
        remediation=_EPHEMERAL_REMEDIATION,
    )


def sign_compliance_bundle(payload: bytes) -> SignatureResult:
    """Sign a canonical-JSON compliance bundle payload.

    Prefers Ed25519 when ``AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM`` is
    set; otherwise returns an HMAC-SHA256 signature using the audit log's
    shared secret.
    """
    primary = _sign_primary(payload)
    pq_signer = _load_pq_signer() if primary.algorithm == ED25519 else None
    if pq_signer is None:
        return primary
    return SignatureResult(
        algorithm=primary.algorithm,
        signature_hex=primary.signature_hex,
        key_id=primary.key_id,
        public_key_pem=primary.public_key_pem,
        pq_algorithm=MLDSA65,
        pq_signature_hex=pq_signer.sign_hex(payload),
        pq_key_id=pq_signer.key_id,
    )


def _sign_primary(payload: bytes) -> SignatureResult:
    signer = _load_ed25519_signer()
    if signer is not None:
        return signer.sign(payload)

    from agent_bom.api.audit_log import sign_export_payload

    return SignatureResult(
        algorithm="HMAC-SHA256",
        signature_hex=sign_export_payload(payload),
        key_id=None,
        public_key_pem=None,
    )


def attach_signer_fields(body: dict[str, Any], disclosure: SignerDisclosure) -> None:
    """Record every signer's algorithm, key id and public key inside the signed body."""
    if disclosure.key_id is not None:
        body["signature_key_id"] = disclosure.key_id
    if disclosure.public_key_pem is not None:
        body["signature_public_key_pem"] = disclosure.public_key_pem
    for extra in disclosure.additional_keys[:1]:
        body["signature_pq_algorithm"] = extra["algorithm"]
        body["signature_pq_key_id"] = extra["key_id"]
        body["signature_pq_public_key_pem"] = extra["public_key_pem"]


def sign_compliance_body(body: dict[str, Any]) -> SignatureResult:
    """Embed the signature(s) in ``body`` and return the primary result.

    ML-DSA-65 signs first (when configured and declared in the body); Ed25519
    then signs the body without ``signature``, which includes ``signature_pq``.
    A verifier that predates hybrid signing reproduces the same canonical form.
    """
    pq_signer = _load_pq_signer() if "signature_pq_algorithm" in body else None
    pq_hex: str | None = None
    if pq_signer is not None:
        pq_hex = pq_signer.sign_hex(pq_canonical_bundle_payload(body))
        body[PQ_SIGNATURE_FIELD] = pq_hex
    primary = _sign_primary(canonical_bundle_payload(body))
    body[SIGNATURE_FIELD] = primary.signature_hex
    if pq_signer is None:
        return primary
    return SignatureResult(
        algorithm=primary.algorithm,
        signature_hex=primary.signature_hex,
        key_id=primary.key_id,
        public_key_pem=primary.public_key_pem,
        pq_algorithm=MLDSA65,
        pq_signature_hex=pq_hex,
        pq_key_id=pq_signer.key_id,
    )


def verify_compliance_signature(payload: bytes, signature_hex: str) -> bool:
    """Verify ``signature_hex`` over ``payload`` with the active signer.

    Returns False for a malformed signature rather than raising, so callers can
    treat "unverifiable" and "tampered" alike. HMAC comparison is constant-time.
    """
    if not signature_hex:
        return False
    signer = _load_ed25519_signer()
    if signer is not None:
        from cryptography.exceptions import InvalidSignature

        try:
            raw = bytes.fromhex(signature_hex)
        except ValueError:
            return False
        try:
            signer.public_key.verify(raw, payload)
        except InvalidSignature:
            return False
        return True

    from agent_bom.api.audit_log import sign_export_payload

    return hmac.compare_digest(sign_export_payload(payload), signature_hex)


def verify_compliance_bundle(
    body: Mapping[str, object],
    *,
    trusted_public_key_pems: Sequence[str] = (),
    shared_secret: str | None = None,
) -> bool:
    """Verify a bundle against the signature it carries in its own body.

    ``trusted_public_key_pems`` / ``shared_secret`` let an off-line verifier
    (``agent-bom attest compliance-verify``) supply key material it obtained
    itself. Key material EMBEDDED in the bundle (``signature_public_key_pem``)
    is never consulted — it is self-attesting and proves only that the file is
    internally consistent. With neither argument the active in-process signer
    is used, which is what the issuing server has.

    Dispatch follows the bundle's own ``signature_algorithm``: an HMAC bundle
    is never checked with a locally configured Ed25519 key, and vice versa.
    """
    return compliance_bundle_verification(body, trusted_public_key_pems=trusted_public_key_pems, shared_secret=shared_secret)[0]


def compliance_bundle_verification(
    body: Mapping[str, object],
    *,
    trusted_public_key_pems: Sequence[str] = (),
    shared_secret: str | None = None,
    require_hybrid: bool | None = None,
) -> tuple[bool, str, list[str]]:
    """Verify a bundle and return ``(verified, reason, algorithms_checked)``.

    ``trusted_public_key_pems`` may mix Ed25519 and ML-DSA-65 keys. Ed25519 is
    always required for an asymmetric bundle. The ML-DSA-65 signature is checked
    whenever the verifier trusts an ML-DSA key and the bundle carries one, and
    is mandatory when ``require_hybrid`` (default: the operator env policy) is on.
    """
    require = hybrid_signatures_required() if require_hybrid is None else require_hybrid
    signature = body.get(SIGNATURE_FIELD)
    if not isinstance(signature, str) or not signature:
        return False, "signature_missing", []
    if trusted_public_key_pems:
        return verify_with_trusted_keys(body, signature, trusted_public_key_pems, require=require)
    declared = body.get("signature_algorithm")
    if declared == ED25519 and shared_secret is None:
        signer = _load_ed25519_signer()
        if signer is None:
            return False, "no_trusted_public_key", []
        pq_signer = _load_pq_signer()
        own = [signer.public_key_pem] + ([pq_signer.public_key_pem] if pq_signer is not None else [])
        return verify_with_trusted_keys(body, signature, own, require=require)
    if require:
        return False, "pq_signature_required", []
    payload = canonical_bundle_payload(body)
    if shared_secret is not None:
        ok = verify_hmac_with_secret(shared_secret, payload, signature)
    elif declared == "HMAC-SHA256":
        from agent_bom.api.audit_log import sign_export_payload

        ok = hmac.compare_digest(sign_export_payload(payload), signature)
    else:
        ok = verify_compliance_signature(payload, signature)
    return ok, "verified" if ok else "signature_mismatch", ["HMAC-SHA256"] if ok else []


def current_public_key_pem() -> str | None:
    """Return the Ed25519 public key PEM for /v1/compliance/verification-key, or None."""
    signer = _load_ed25519_signer()
    return signer.public_key_pem if signer is not None else None


def current_key_id() -> str | None:
    """Return the Ed25519 key_id, or None when only HMAC is configured."""
    signer = _load_ed25519_signer()
    return signer.key_id if signer is not None else None


def describe_signing_posture() -> dict[str, object]:
    """Return operator-facing compliance bundle signing posture."""
    signer = _load_ed25519_signer()
    if signer is not None:
        return {
            "algorithm": "Ed25519",
            "mode": "asymmetric_public_key",
            "configured": True,
            "key_id": signer.key_id,
            "public_key_endpoint": "/v1/compliance/verification-key",
            "auditor_distributable": True,
            "uses_audit_hmac_secret": False,
            "persists_across_restart": True,
            "additional_algorithms": [MLDSA65] if _load_pq_signer() is not None else [],
            "message": (
                "Compliance evidence bundles are signed with Ed25519. "
                "External verifiers only need the public key, not shared secret material."
            ),
            **_describe_rotation_posture(),
        }

    from agent_bom.api.audit_log import describe_audit_hmac_status

    audit_hmac = describe_audit_hmac_status()
    return {
        "algorithm": "HMAC-SHA256",
        "mode": "shared_secret",
        "configured": bool(audit_hmac["configured"]),
        "key_id": None,
        "public_key_endpoint": None,
        "auditor_distributable": False,
        "uses_audit_hmac_secret": True,
        "additional_algorithms": [],
        "persists_across_restart": bool(audit_hmac["persists_across_restart"]),
        "message": (
            "Compliance evidence bundles are signed with the same shared secret family as the audit export path. "
            "For auditor-distributable verification, switch to Ed25519."
        ),
        "rotation_tracking_supported": bool(audit_hmac["rotation_tracking_supported"]),
        "rotation_tracking_status": audit_hmac.get("rotation_tracking_status", "supported"),
        "rotation_status": audit_hmac["rotation_status"],
        "rotation_method": audit_hmac["rotation_method"],
        "rotation_days": audit_hmac["rotation_days"],
        "max_age_days": audit_hmac["max_age_days"],
        "last_rotated": audit_hmac["last_rotated"],
        "age_days": audit_hmac["age_days"],
        "rotation_message": (
            "Compliance evidence currently inherits audit HMAC rotation posture because HMAC signing reuses the audit secret family."
        ),
    }
