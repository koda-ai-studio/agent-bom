"""Certificates and keys: public metadata only, never private-key bytes.

Every key and certificate here is generated at test time; nothing key-shaped is committed.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from agent_bom.cbom.classify import QUANTUM_VULNERABLE, WEAK_NOW, classify
from agent_bom.cbom.key_material import MAX_KEY_FILE_BYTES, detect_key_material, is_key_material_candidate
from agent_bom.cbom.models import CryptoAsset


def _cert(key, issuer_key=None, *, days: int = 30, hash_alg=None, cn: str = "test.invalid") -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=2))
        .not_valid_after(now + dt.timedelta(days=days))
    )
    return builder.sign(issuer_key or key, hash_alg if hash_alg is not None else hashes.SHA256())


def _pkcs8(key, password: bytes | None = None) -> bytes:
    encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)


def _body(pem: bytes) -> str:
    return "".join(line for line in pem.decode().splitlines() if not line.startswith("-----"))


def test_self_signed_rsa_certificate_pem(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "server.crt"
    path.write_bytes(_cert(key).public_bytes(serialization.Encoding.PEM))
    assets, unsupported = detect_key_material(path, "server.crt")
    assert unsupported == []
    (asset,) = assets
    assert asset.asset_type == "certificate" and asset.algorithm == "RSA" and asset.key_size == 2048
    assert asset.certificate["self_signed"] is True
    assert asset.certificate["signature_algorithm"] == "sha256WithRSAEncryption"
    assert asset.certificate["expired"] is False and asset.certificate["not_after"]
    assert asset.classification == QUANTUM_VULNERABLE and asset.line == 1


def test_der_ec_certificate_and_expired_flag(tmp_path: Path):
    key = ec.generate_private_key(ec.SECP384R1())
    path = tmp_path / "ca.der"
    path.write_bytes(_cert(key, days=-1).public_bytes(serialization.Encoding.DER))
    (asset,) = detect_key_material(path, "ca.der")[0]
    assert asset.algorithm == "ECDSA" and asset.curve == "P-384" and asset.language == "der"
    assert asset.certificate["expired"] is True


def test_sha1_signed_certificate_is_weak_now():
    # cryptography 50 refuses to sign with SHA-1, so the parsed shape is built directly.
    asset = CryptoAsset("certificate", "RSA", "pke", "legacy.pem", 1, "file:pem", "pem", key_size=2048)
    asset.certificate = {"signature_hash": "SHA-1"}
    assert classify(asset).classification == WEAK_NOW
    assert "certificate is signed with SHA-1" in asset.reasons


def test_small_rsa_public_key_is_weak_now(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    path = tmp_path / "id.pub.pem"
    path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (asset,) = detect_key_material(path, "id.pub.pem")[0]
    assert asset.material_type == "public-key" and asset.key_size == 1024 and asset.classification == WEAK_NOW


def test_unencrypted_private_key_reports_algorithm_without_key_bytes(tmp_path: Path):
    pem = _pkcs8(ed25519.Ed25519PrivateKey.generate())
    path = tmp_path / "signing.key"
    path.write_bytes(pem)
    (asset,) = detect_key_material(path, "signing.key")[0]
    assert asset.material_type == "private-key" and asset.algorithm == "Ed25519"
    serialized = json.dumps(asset.to_dict())
    body = _body(pem)
    assert all(body[i : i + 12] not in serialized for i in range(0, len(body) - 12))


def test_ec_private_key_curve_from_header(tmp_path: Path):
    path = tmp_path / "ec.pem"
    path.write_bytes(_pkcs8(ec.generate_private_key(ec.SECP256R1())))
    (asset,) = detect_key_material(path, "ec.pem")[0]
    assert asset.algorithm == "ECDSA" and asset.curve == "P-256" and asset.material_type == "private-key"


def test_encrypted_private_key_is_present_but_unreadable(tmp_path: Path):
    path = tmp_path / "enc.pem"
    path.write_bytes(_pkcs8(rsa.generate_private_key(public_exponent=65537, key_size=2048), b"placeholder-pass"))
    (asset,) = detect_key_material(path, "enc.pem")[0]
    assert asset.readable is False and asset.unreadable_reason and asset.algorithm == "unknown"


def test_pkcs12_is_never_opened_and_jks_is_unsupported(tmp_path: Path):
    p12 = tmp_path / "bundle.p12"
    p12.write_bytes(b"\x30\x82\x01\x00placeholder")
    jks = tmp_path / "trust.jks"
    jks.write_bytes(b"\xfe\xed\xfe\xed\x00\x00\x00\x02")
    (p12_asset,) = detect_key_material(p12, "bundle.p12")[0]
    assert p12_asset.readable is False and p12_asset.material_type == "keystore"
    assets, unsupported = detect_key_material(jks, "trust.jks")
    assert assets == [] and unsupported == [
        {"file": "trust.jks", "format": "jks", "reason": "JKS keystores are not parsed in this release"}
    ]


def test_ssh_public_key(tmp_path: Path):
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    path = tmp_path / "id_ed25519.pub"
    path.write_bytes(key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" user@host\n")
    (asset,) = detect_key_material(path, "id_ed25519.pub")[0]
    assert asset.algorithm == "Ed25519" and asset.language == "ssh"


def test_bounds_and_candidates(tmp_path: Path):
    big = tmp_path / "big.pem"
    big.write_bytes(b"x" * (MAX_KEY_FILE_BYTES + 1))
    assert detect_key_material(big, "big.pem") == ([], [{"file": "big.pem", "format": "pem", "reason": "file exceeds size limit"}])
    assert is_key_material_candidate(Path("a/server.crt")) and is_key_material_candidate(Path("x.p12"))
    assert not is_key_material_candidate(Path("a/readme.md"))


def test_garbage_pem_is_ignored(tmp_path: Path):
    path = tmp_path / "junk.pem"
    path.write_text("-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n")
    assets, unsupported = detect_key_material(path, "junk.pem")
    assert assets == [] and unsupported and unsupported[0]["reason"].startswith("unparseable")
