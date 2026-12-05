"""Hybrid Ed25519 + ML-DSA-65 signatures over SBOM, MCP scan and compliance artifacts.

The hybrid format must stay readable by verifiers that only know Ed25519: the
DSSE ``signatures`` list keeps exactly one Ed25519 entry and the compliance
bundle's ``signature`` still covers ``body minus signature``. The ML-DSA
signature rides alongside and is required only under the strict policy.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from agent_bom.api import compliance_signing
from agent_bom.cli._attest_group import attest_group
from agent_bom.evidence.hybrid_signing import MLDSA65, public_key_id
from agent_bom.mcp_scan_attestation import (
    Ed25519MCPScanSigner,
    MCPScanEvidence,
    MCPScanTrustPolicy,
    sign_mcp_scan_attestation,
    verify_mcp_scan_attestation,
)
from agent_bom.sbom_attestation import AttestationTrustError, AttestationTrustPolicy, sign_sbom_file, verify_sbom_attestation

_ED_ENV = "AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM"
_PQ_ENV = "AGENT_BOM_COMPLIANCE_MLDSA65_PRIVATE_KEY_PEM"
_STRICT_ENV = "AGENT_BOM_REQUIRE_HYBRID_SIGNATURES"


def _private_pem(key: Any) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _public_pem(key: Any) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> Any:
    ed = Ed25519PrivateKey.generate()
    pq = MLDSA65PrivateKey.generate()
    for name in (_ED_ENV, _PQ_ENV):
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.setenv(_ED_ENV, _private_pem(ed))
    monkeypatch.setenv(_PQ_ENV, _private_pem(pq))
    monkeypatch.delenv(_STRICT_ENV, raising=False)
    compliance_signing.reset_signer_cache_for_tests()
    yield ed, pq
    compliance_signing.reset_signer_cache_for_tests()


def _sbom(tmp_path: Path) -> Path:
    path = tmp_path / "report.cdx.json"
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
    return path


def _sbom_policy(*pems: str, **over: Any) -> AttestationTrustPolicy:
    return AttestationTrustPolicy.from_public_key_pems(list(pems), expected_tenant_id="local", **over)


# --- key ids ------------------------------------------------------------------


def test_key_id_is_sha256_of_spki_der_and_stable_across_reloads() -> None:
    pq = MLDSA65PrivateKey.generate()
    der = pq.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    reloaded = serialization.load_pem_private_key(_private_pem(pq).encode(), password=None)

    assert public_key_id(pq.public_key()) == hashlib.sha256(der).hexdigest()
    assert public_key_id(reloaded.public_key()) == public_key_id(pq.public_key())
    ed = Ed25519PrivateKey.generate()
    ed_der = ed.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert public_key_id(ed.public_key()) == hashlib.sha256(ed_der).hexdigest()


# --- SBOM attestations ----------------------------------------------------------


def test_sbom_hybrid_round_trip_records_both_algorithms(tmp_path: Path, keys: Any) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)

    signed = sign_sbom_file(path)

    assert signed.algorithm == "Ed25519"
    assert signed.algorithms == ("Ed25519", MLDSA65)
    assert signed.pq_key_id == public_key_id(pq.public_key())
    envelope = json.loads(Path(signed.attestation_path).read_text())
    assert len(envelope["signatures"]) == 1
    assert set(envelope["signatures"][0]) == {"keyid", "sig"}
    meta = envelope["_agentBom"]
    assert "algorithm" not in meta
    assert meta["signers"] == [
        {"keyid": public_key_id(ed.public_key()), "algorithm": "Ed25519"},
        {"keyid": public_key_id(pq.public_key()), "algorithm": MLDSA65},
    ]
    [extra] = meta["additionalSignatures"]
    assert extra["algorithm"] == MLDSA65 and extra["keyid"] == public_key_id(pq.public_key())
    assert len(base64.b64decode(extra["sig"])) == 3309
    detached = json.loads(Path(signed.signature_path).read_text())
    assert detached["algorithm"] == "Ed25519"
    assert detached["additionalSignatures"][0]["algorithm"] == MLDSA65

    result = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq), require_hybrid=True))

    assert result.verified is True, result.reason
    assert result.algorithms == ["Ed25519", MLDSA65]
    assert result.pq_key_id == public_key_id(pq.public_key())
    assert "pq_signature=ok" in result.checks
    assert "detached_pq_signature=ok" in result.checks


def test_sbom_hybrid_artifact_still_verifies_for_ed25519_only_verifier(tmp_path: Path, keys: Any) -> None:
    ed, _pq = keys
    path = _sbom(tmp_path)
    sign_sbom_file(path)

    result = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed)))

    assert result.verified is True, result.reason
    assert result.algorithms == ["Ed25519"]
    assert "pq_signature=untrusted" in result.checks


def test_sbom_old_ed25519_only_artifact_still_verifies(tmp_path: Path, keys: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    ed, pq = keys
    monkeypatch.delenv(_PQ_ENV)
    path = _sbom(tmp_path)
    signed = sign_sbom_file(path)
    envelope = json.loads(Path(signed.attestation_path).read_text())
    # Byte-shape of an artifact written before hybrid support existed.
    envelope["_agentBom"] = {"schemaVersion": envelope["_agentBom"]["schemaVersion"]}
    Path(signed.attestation_path).write_text(json.dumps(envelope))

    result = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq)))

    assert result.verified is True, result.reason
    assert result.algorithms == ["Ed25519"]


def test_sbom_tampered_payload_fails_both_signatures(tmp_path: Path, keys: Any) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)
    signed = sign_sbom_file(path)
    envelope = json.loads(Path(signed.attestation_path).read_text())
    statement = json.loads(base64.b64decode(envelope["payload"]))
    statement["predicate"]["agentBom"]["tenantId"] = "other"
    envelope["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    Path(signed.attestation_path).write_text(json.dumps(envelope))

    ed_only = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed)))
    hybrid = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq), require_hybrid=True))

    assert ed_only.verified is False and ed_only.reason == "signature_invalid"
    assert hybrid.verified is False and hybrid.reason == "signature_invalid"

    # ML-DSA alone also rejects the altered payload: forge Ed25519 out of the picture.
    from agent_bom.evidence.hybrid_signing import verify_mldsa65
    from agent_bom.sbom_attestation import _DSSE_PAYLOAD_TYPE, dsse_pae

    pq_sig = envelope["_agentBom"]["additionalSignatures"][0]["sig"]
    assert not verify_mldsa65(pq.public_key(), pq_sig, dsse_pae(_DSSE_PAYLOAD_TYPE, base64.b64decode(envelope["payload"])))


def test_sbom_tampered_pq_signature_fails_when_pq_key_trusted(tmp_path: Path, keys: Any) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)
    signed = sign_sbom_file(path)
    envelope = json.loads(Path(signed.attestation_path).read_text())
    raw = bytearray(base64.b64decode(envelope["_agentBom"]["additionalSignatures"][0]["sig"]))
    raw[10] ^= 0x01
    envelope["_agentBom"]["additionalSignatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    Path(signed.attestation_path).write_text(json.dumps(envelope))

    result = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq)))

    assert result.verified is False
    assert result.reason == "pq_signature_invalid"


def test_sbom_stripped_pq_signature_fails_under_strict_policy(tmp_path: Path, keys: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)
    signed = sign_sbom_file(path)
    envelope = json.loads(Path(signed.attestation_path).read_text())
    del envelope["_agentBom"]["additionalSignatures"]
    Path(signed.attestation_path).write_text(json.dumps(envelope))

    lenient = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq)))
    assert lenient.verified is True

    monkeypatch.setenv(_STRICT_ENV, "1")
    strict = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq)))
    assert strict.verified is False
    assert strict.reason == "pq_signature_required"


def test_sbom_strict_policy_needs_a_trusted_pq_key(keys: Any) -> None:
    ed, _pq = keys
    with pytest.raises(AttestationTrustError, match="trusted_pq_public_key_required"):
        _sbom_policy(_public_pem(ed), require_hybrid=True)


def test_sbom_declared_algorithm_cannot_retarget_a_key(tmp_path: Path, keys: Any) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)
    signed = sign_sbom_file(path)
    envelope = json.loads(Path(signed.attestation_path).read_text())
    envelope["_agentBom"]["signers"][0]["algorithm"] = MLDSA65
    Path(signed.attestation_path).write_text(json.dumps(envelope))

    result = verify_sbom_attestation(path, trust_policy=_sbom_policy(_public_pem(ed), _public_pem(pq)))

    assert result.verified is False
    assert result.reason == "signer_metadata_invalid"


def test_cli_verify_accepts_mldsa_public_key_and_strict_flag(tmp_path: Path, keys: Any) -> None:
    ed, pq = keys
    path = _sbom(tmp_path)
    sign_sbom_file(path)
    (tmp_path / "ed.pem").write_text(_public_pem(ed))
    (tmp_path / "pq.pem").write_text(_public_pem(pq))

    out = CliRunner().invoke(
        attest_group,
        [
            "verify",
            str(path),
            "--tenant-id",
            "local",
            "--public-key",
            str(tmp_path / "ed.pem"),
            "--public-key",
            str(tmp_path / "pq.pem"),
            "--require-hybrid",
            "--json",
        ],
    )

    assert out.exit_code == 0, out.output
    body = json.loads(out.output)
    assert body["verified"] is True
    assert body["algorithms"] == ["Ed25519", MLDSA65]


# --- MCP scan attestations ---------------------------------------------------------

_ISSUED = datetime(2026, 7, 18, 12, 0, tzinfo=timezone.utc)


def _evidence() -> MCPScanEvidence:
    return MCPScanEvidence(
        tenant_id="tenant-a",
        scan_id="scan-0001",
        run_id="run-0001",
        catalog_id="io.github.acme/mcp-weather",
        instance_digest="a" * 64,
        capability_fingerprint="fp-" + "0" * 16,
        sbom_digest="b" * 64,
        evidence_digest="c" * 64,
        verdict="PASS",
        scanner_version="9.9.9",
        references={},
        issued_at=_ISSUED,
        observed_at=_ISSUED - timedelta(minutes=1),
        ttl_seconds=3600,
        nonce="ab" * 16,
        attestation_id="018f1f5e-7b44-7a86-b5af-010203040506",
    )


def _mcp_policy(*pems: str, **over: Any) -> MCPScanTrustPolicy:
    return MCPScanTrustPolicy.from_public_key_pems(list(pems), expected_tenant_id="tenant-a", max_age_seconds=7200, **over)


def test_mcp_hybrid_round_trip_and_strict_policy() -> None:
    ed, pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
    envelope = sign_mcp_scan_attestation(_evidence(), signer=Ed25519MCPScanSigner(ed, pq_private_key=pq))
    now = _ISSUED + timedelta(seconds=60)

    assert len(envelope["signatures"]) == 1
    assert envelope["_agentBom"]["additionalSignatures"][0]["keyid"] == public_key_id(pq.public_key())

    hybrid = verify_mcp_scan_attestation(envelope, trust_policy=_mcp_policy(_public_pem(ed), _public_pem(pq), require_hybrid=True), now=now)
    assert hybrid.verified is True, hybrid.reason
    assert hybrid.algorithms == ["Ed25519", MLDSA65]

    old = verify_mcp_scan_attestation(envelope, trust_policy=_mcp_policy(_public_pem(ed)), now=now)
    assert old.verified is True and old.algorithms == ["Ed25519"]

    stripped = copy.deepcopy(envelope)
    del stripped["_agentBom"]["additionalSignatures"]
    refused = verify_mcp_scan_attestation(
        stripped, trust_policy=_mcp_policy(_public_pem(ed), _public_pem(pq), require_hybrid=True), now=now
    )
    assert refused.verified is False and refused.reason == "pq_signature_required"

    tampered = copy.deepcopy(envelope)
    statement = json.loads(base64.b64decode(tampered["payload"]))
    statement["predicate"]["agentBom"]["verdict"] = "FAIL"
    tampered["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    for policy in (_mcp_policy(_public_pem(ed)), _mcp_policy(_public_pem(ed), _public_pem(pq), require_hybrid=True)):
        assert verify_mcp_scan_attestation(tampered, trust_policy=policy, now=now).reason == "signature_invalid"


def test_mcp_signer_from_env_loads_optional_pq_key(monkeypatch: pytest.MonkeyPatch) -> None:
    ed, pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
    monkeypatch.setenv("AGENT_BOM_MCP_SCAN_ED25519_PRIVATE_KEY_PEM", _private_pem(ed))
    monkeypatch.setenv("AGENT_BOM_MCP_SCAN_MLDSA65_PRIVATE_KEY_PEM", _private_pem(pq))

    signer = Ed25519MCPScanSigner.from_env()

    assert signer.pq_key_id == public_key_id(pq.public_key())


def test_pq_env_rejects_an_ed25519_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_bom.sbom_attestation import AttestationSigningError

    monkeypatch.setenv("AGENT_BOM_MCP_SCAN_ED25519_PRIVATE_KEY_PEM", _private_pem(Ed25519PrivateKey.generate()))
    monkeypatch.setenv("AGENT_BOM_MCP_SCAN_MLDSA65_PRIVATE_KEY_PEM", _private_pem(Ed25519PrivateKey.generate()))

    with pytest.raises(AttestationSigningError, match="mldsa65_signing_key_not_mldsa65"):
        Ed25519MCPScanSigner.from_env()


# --- compliance bundles --------------------------------------------------------------


def _signed_body(keys: Any) -> dict[str, Any]:
    disclosure = compliance_signing.describe_signer_disclosure()
    body: dict[str, Any] = {"schema_version": "v1", "tenant_id": "tenant-a", "signature_algorithm": disclosure.algorithm}
    compliance_signing.attach_signer_fields(body, disclosure)
    compliance_signing.sign_compliance_body(body)
    return body


def test_compliance_hybrid_bundle_round_trip(keys: Any) -> None:
    ed, pq = keys
    body = _signed_body(keys)

    assert body["signature_algorithm"] == "Ed25519"
    assert body["signature_pq_algorithm"] == MLDSA65
    assert body["signature_pq_key_id"] == public_key_id(pq.public_key())[:16]
    assert len(bytes.fromhex(body["signature_pq"])) == 3309
    # The pre-hybrid auditor recipe still works: Ed25519 over body minus `signature`.
    canonical = json.dumps({k: v for k, v in body.items() if k != "signature"}, sort_keys=True).encode()
    ed.public_key().verify(bytes.fromhex(body["signature"]), canonical)

    ok, reason, algorithms = compliance_signing.compliance_bundle_verification(
        body, trusted_public_key_pems=[_public_pem(ed), _public_pem(pq)], require_hybrid=True
    )
    assert (ok, reason, algorithms) == (True, "verified", ["Ed25519", MLDSA65])
    assert compliance_signing.verify_compliance_bundle(body, trusted_public_key_pems=[_public_pem(ed)])


def test_compliance_tamper_and_strip(keys: Any) -> None:
    ed, pq = keys
    trusted = [_public_pem(ed), _public_pem(pq)]
    body = _signed_body(keys)

    tampered = dict(body, tenant_id="tenant-b")
    assert compliance_signing.compliance_bundle_verification(tampered, trusted_public_key_pems=[_public_pem(ed)])[0] is False
    assert compliance_signing.compliance_bundle_verification(tampered, trusted_public_key_pems=trusted, require_hybrid=True)[0] is False
    pq_payload = compliance_signing.pq_canonical_bundle_payload(tampered)
    # The ML-DSA signature alone also rejects the altered body.
    from agent_bom.evidence.hybrid_signing import verify_mldsa65_hex

    assert not verify_mldsa65_hex(pq.public_key(), body["signature_pq"], pq_payload)

    stripped = {k: v for k, v in body.items() if not k.startswith("signature_pq")}
    ok, reason, _ = compliance_signing.compliance_bundle_verification(stripped, trusted_public_key_pems=trusted, require_hybrid=True)
    assert ok is False and reason in {"signature_mismatch", "pq_signature_required"}


def test_compliance_strict_rejects_ed25519_only_bundle(keys: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    ed, pq = keys
    monkeypatch.delenv(_PQ_ENV)
    compliance_signing.reset_signer_cache_for_tests()
    body = _signed_body(keys)
    assert "signature_pq" not in body
    trusted = [_public_pem(ed), _public_pem(pq)]

    assert compliance_signing.compliance_bundle_verification(body, trusted_public_key_pems=trusted)[0] is True
    monkeypatch.setenv(_STRICT_ENV, "true")
    ok, reason, _ = compliance_signing.compliance_bundle_verification(body, trusted_public_key_pems=trusted)
    assert (ok, reason) == (False, "pq_signature_required")


def test_compliance_disclosure_exposes_pq_key(keys: Any) -> None:
    _ed, pq = keys
    disclosure = compliance_signing.describe_signer_disclosure()

    assert disclosure.additional_keys == [
        {
            "algorithm": MLDSA65,
            "key_id": public_key_id(pq.public_key())[:16],
            "public_key_pem": _public_pem(pq),
        }
    ]
    posture = compliance_signing.describe_signing_posture()
    assert posture["additional_algorithms"] == [MLDSA65]


def test_compliance_pq_key_without_ed25519_is_not_used(monkeypatch: pytest.MonkeyPatch, keys: Any) -> None:
    monkeypatch.delenv(_ED_ENV)
    compliance_signing.reset_signer_cache_for_tests()

    assert compliance_signing.describe_signer_disclosure().additional_keys == []


def test_signing_logs_never_carry_key_material(keys: Any, caplog: pytest.LogCaptureFixture, tmp_path: Path) -> None:
    ed, pq = keys
    caplog.set_level(logging.DEBUG)
    _signed_body(keys)
    sign_sbom_file(_sbom(tmp_path))

    text = caplog.text
    for secret in (_private_pem(ed), _private_pem(pq)):
        body = "".join(line for line in secret.splitlines() if "-----" not in line)
        assert body[:40] not in text
    assert "PRIVATE KEY" not in text
