"""Certificates and keys found as files: public metadata only.

Rules this module keeps:

* Certificates and public keys are parsed with the pinned ``cryptography``
  library. Subject, issuer, validity, signature algorithm, key algorithm and
  size are public by definition.
* A private key is never loaded, decrypted or emitted. For an unencrypted
  PKCS#8 key only the leading ``AlgorithmIdentifier`` is base64-decoded, a few
  bytes at a time, and decoding stops before the key itself. Traditional
  ``RSA/EC/DSA PRIVATE KEY`` headers name the algorithm. Encrypted keys are
  reported as present and unreadable.
* PKCS#12 bundles are never opened: reading one, even without a password,
  loads its private key. They are reported as present and unreadable.
* JKS keystores are listed as unsupported; no Java keystore parser ships in
  the base install.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
import warnings
from pathlib import Path
from typing import Any, Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, mldsa, rsa, x448, x25519
from cryptography.utils import CryptographyDeprecationWarning

from agent_bom.cbom.classify import classify
from agent_bom.cbom.models import CryptoAsset
from agent_bom.security import sanitize_text

MAX_KEY_FILE_BYTES = 1024 * 1024
MAX_PEM_BLOCKS = 50
_CERT_EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der", ".key", ".pub"})
_KEYSTORE_EXTENSIONS = frozenset({".p12", ".pfx"})
_JKS_EXTENSIONS = frozenset({".jks", ".keystore"})
_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL)
_SSH_PUBLIC = re.compile(rb"^(ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+", re.MULTILINE)
_KEY_ALGORITHM_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_CURVE_OIDS = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1"}
_CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "secp256k1": "secp256k1"}
_TRADITIONAL_PRIVATE = {b"RSA PRIVATE KEY": "RSA", b"EC PRIVATE KEY": "ECDSA", b"DSA PRIVATE KEY": "DSA"}


def is_key_material_candidate(path: Path) -> bool:
    suffix = path.suffix.lower()
    return suffix in _CERT_EXTENSIONS or suffix in _KEYSTORE_EXTENSIONS or suffix in _JKS_EXTENSIONS


def detect_key_material(path: Path, rel: str) -> tuple[list[CryptoAsset], list[dict[str, str]]]:
    """Return (assets, unsupported) for one candidate file."""
    suffix = path.suffix.lower()
    fmt = "pkcs12" if suffix in _KEYSTORE_EXTENSIONS else "jks" if suffix in _JKS_EXTENSIONS else "der" if suffix == ".der" else "pem"
    try:
        size = path.stat().st_size
    except OSError:
        return [], [{"file": rel, "format": fmt, "reason": "file could not be read"}]
    if size > MAX_KEY_FILE_BYTES:
        return [], [{"file": rel, "format": fmt, "reason": "file exceeds size limit"}]
    if fmt == "jks":
        return [], [{"file": rel, "format": "jks", "reason": "JKS keystores are not parsed in this release"}]
    if fmt == "pkcs12":
        asset = _asset(rel, 1, "unknown", "other", "pkcs12", asset_type="related-crypto-material", material_type="keystore")
        asset.readable = False
        asset.unreadable_reason = "PKCS#12 bundles are not opened: reading one loads its private key"
        return [classify(asset)], []
    try:
        data = path.read_bytes()
    except OSError:
        return [], [{"file": rel, "format": fmt, "reason": "file could not be read"}]
    if b"-----BEGIN " in data:
        return _pem_assets(data, rel)
    ssh = _SSH_PUBLIC.search(data)
    if ssh:
        return _ssh_asset(ssh.group(0), rel, data[: ssh.start()].count(b"\n") + 1)
    return _der_assets(data, rel)


def _asset(rel: str, line: int, algorithm: str, primitive: str, language: str, **fields: Any) -> CryptoAsset:
    return CryptoAsset(asset_type=str(fields.pop("asset_type", "related-crypto-material")), algorithm=algorithm, primitive=primitive,
                       file=rel, line=line, api=f"file:{language}", language=language, **fields)  # fmt: skip


def _pem_assets(data: bytes, rel: str) -> tuple[list[CryptoAsset], list[dict[str, str]]]:
    assets: list[CryptoAsset] = []
    unsupported: list[dict[str, str]] = []
    for index, match in enumerate(_PEM_BLOCK.finditer(data)):
        if index >= MAX_PEM_BLOCKS:
            unsupported.append({"file": rel, "format": "pem", "reason": f"more than {MAX_PEM_BLOCKS} PEM blocks; the rest were skipped"})
            break
        label, line = match.group(1), data[: match.start()].count(b"\n") + 1
        try:
            asset = _pem_block(label, match.group(0), match.group(2), rel, line)
        except (ValueError, TypeError, binascii.Error):
            unsupported.append({"file": rel, "format": "pem", "reason": f"unparseable {label.decode(errors='replace').lower()} block"})
            continue
        if asset is not None:
            assets.append(classify(asset))
    return assets, unsupported


def _pem_block(label: bytes, block: bytes, body: bytes, rel: str, line: int) -> Optional[CryptoAsset]:
    if label in {b"CERTIFICATE", b"TRUSTED CERTIFICATE"}:
        return _certificate_asset(x509.load_pem_x509_certificate(block), rel, line, "pem")
    if label in {b"PUBLIC KEY", b"RSA PUBLIC KEY"}:
        asset = _public_key_asset(serialization.load_pem_public_key(block), rel, line, "pem")
        asset.material_type = "public-key"
        return asset
    if label == b"ENCRYPTED PRIVATE KEY" or (label in _TRADITIONAL_PRIVATE and b"ENCRYPTED" in body[:200]):
        asset = _asset(rel, line, "unknown", "other", "pem", material_type="private-key")
        asset.readable, asset.unreadable_reason = False, "encrypted private key: present, not decrypted"
        return asset
    if label in _TRADITIONAL_PRIVATE:
        return _asset(rel, line, _TRADITIONAL_PRIVATE[label], "signature", "pem", material_type="private-key")
    if label == b"PRIVATE KEY":
        algorithm, curve = _pkcs8_algorithm(body)
        return _named_key_asset(algorithm, curve, rel, line, "pem", material_type="private-key")
    if label == b"OPENSSH PRIVATE KEY":
        asset = _asset(rel, line, "unknown", "other", "pem", material_type="private-key")
        asset.readable, asset.unreadable_reason = False, "OpenSSH private key: present, not parsed"
        return asset
    return None


def _named_key_asset(algorithm: str, curve: Optional[str], rel: str, line: int, language: str, **fields: Any) -> CryptoAsset:
    parameter_set = None
    if algorithm.startswith(("ML-DSA-", "ML-KEM-")):
        algorithm, parameter_set = algorithm[:6], algorithm[7:]
    primitive = "kem" if algorithm == "ML-KEM" else "key-agree" if algorithm in {"X25519", "X448", "DH"} else "signature"
    return _asset(rel, line, algorithm, primitive, language, curve=curve, parameter_set=parameter_set, **fields)


class _LazyBase64:
    """Decode a base64 body three bytes at a time, only as far as a parser asks."""

    def __init__(self, body: bytes) -> None:
        self._chars = re.sub(rb"\s+", b"", body)
        self._buf = b""

    def get(self, end: int) -> bytes:
        while len(self._buf) < end:
            start = len(self._buf) // 3 * 4
            chunk = self._chars[start : start + 4]
            if len(chunk) < 4:
                raise ValueError("truncated")
            self._buf += base64.b64decode(chunk, validate=True)
        return self._buf[:end]


def _der_header(reader: _LazyBase64, offset: int) -> tuple[int, int, int]:
    """Return (tag, content_offset, content_length) of the DER element at *offset*."""
    head = reader.get(offset + 2)
    tag, first = head[offset], head[offset + 1]
    if first < 0x80:
        return tag, offset + 2, first
    count = first & 0x7F
    if count == 0 or count > 4:
        raise ValueError("unsupported DER length")
    raw = reader.get(offset + 2 + count)[offset + 2 :]
    return tag, offset + 2 + count, int.from_bytes(raw, "big")


def _oid(raw: bytes) -> str:
    first = raw[0]
    parts = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _pkcs8_algorithm(body: bytes) -> tuple[str, Optional[str]]:
    """Read only the PKCS#8 ``AlgorithmIdentifier``: SEQUENCE { INTEGER, SEQUENCE { OID, params } , ...}."""
    reader = _LazyBase64(body)
    tag, offset, _ = _der_header(reader, 0)
    if tag != 0x30:
        raise ValueError("not a PKCS#8 sequence")
    tag, content, length = _der_header(reader, offset)
    if tag != 0x02:
        raise ValueError("missing version")
    tag, alg_offset, _alg_len = _der_header(reader, content + length)
    if tag != 0x30:
        raise ValueError("missing AlgorithmIdentifier")
    tag, oid_offset, oid_len = _der_header(reader, alg_offset)
    oid = _oid(reader.get(oid_offset + oid_len)[oid_offset:])
    algorithm = _KEY_ALGORITHM_OIDS.get(oid, "unknown")
    curve = None
    if algorithm == "ECDSA":
        tag, param_offset, param_len = _der_header(reader, oid_offset + oid_len)
        if tag == 0x06:
            curve = _CURVE_OIDS.get(_oid(reader.get(param_offset + param_len)[param_offset:]))
    return algorithm, curve


def _public_key_asset(key: Any, rel: str, line: int, language: str, **fields: Any) -> CryptoAsset:
    if isinstance(key, rsa.RSAPublicKey):
        return _asset(rel, line, "RSA", "pke", language, key_size=key.key_size, **fields)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return _asset(
            rel,
            line,
            "ECDSA",
            "signature",
            language,
            key_size=key.curve.key_size,
            curve=_CURVE_NAMES.get(key.curve.name, key.curve.name),
            **fields,
        )
    if isinstance(key, dsa.DSAPublicKey):
        return _asset(rel, line, "DSA", "signature", language, key_size=key.key_size, **fields)
    if _is_dh_public_key(key):
        return _asset(rel, line, "DH", "key-agree", language, key_size=key.key_size, **fields)
    simple = {
        ed25519.Ed25519PublicKey: "Ed25519",
        ed448.Ed448PublicKey: "Ed448",
        x25519.X25519PublicKey: "X25519",
        x448.X448PublicKey: "X448",
    }
    for cls, name in simple.items():
        if isinstance(key, cls):
            return _named_key_asset(name, None, rel, line, language, **fields)
    for size in ("44", "65", "87"):
        if isinstance(key, getattr(mldsa, f"MLDSA{size}PublicKey", ())):
            return _named_key_asset(f"ML-DSA-{size}", None, rel, line, language, **fields)
    return _asset(rel, line, "unknown", "other", language, **fields)


def _is_dh_public_key(key: Any) -> bool:
    # Reading ``dh.DHPublicKey`` warns that finite-field DH is deprecated; that is about using DH, not detecting it.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return isinstance(key, dh.DHPublicKey)


def _certificate_asset(cert: Any, rel: str, line: int, language: str) -> CryptoAsset:
    try:
        public_key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        public_key = None
    asset = _public_key_asset(public_key, rel, line, language, asset_type="certificate", material_type="certificate")
    try:
        sig_hash = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        sig_hash = None
    hash_name = {"sha1": "SHA-1", "md5": "MD5"}.get(sig_hash.name, sig_hash.name.upper()) if sig_hash is not None else None
    oid = cert.signature_algorithm_oid
    not_after = cert.not_valid_after_utc
    self_signed = cert.issuer == cert.subject
    if self_signed:
        try:
            cert.verify_directly_issued_by(cert)
        except (ValueError, TypeError, UnsupportedAlgorithm, Exception):  # noqa: BLE001 - any verify failure means not self-signed
            self_signed = False
    asset.certificate = {
        "subject": sanitize_text(cert.subject.rfc4514_string(), max_len=256),
        "issuer": sanitize_text(cert.issuer.rfc4514_string(), max_len=256),
        "serial_number": format(cert.serial_number, "x")[:64],
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": not_after < dt.datetime.now(dt.timezone.utc),
        "self_signed": self_signed,
        "signature_algorithm": getattr(oid, "_name", None) or oid.dotted_string,
        "signature_algorithm_oid": oid.dotted_string,
        "signature_hash": hash_name,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "format": "X.509",
    }
    return asset


def _der_assets(data: bytes, rel: str) -> tuple[list[CryptoAsset], list[dict[str, str]]]:
    try:
        return [classify(_certificate_asset(x509.load_der_x509_certificate(data), rel, 1, "der"))], []
    except ValueError:
        pass
    try:
        asset = _public_key_asset(serialization.load_der_public_key(data), rel, 1, "der", material_type="public-key")
        return [classify(asset)], []
    except (ValueError, TypeError):
        pass
    if rel.lower().endswith((".der", ".cer", ".crt")):
        return [], [{"file": rel, "format": "der", "reason": "unparseable: not a DER certificate or public key"}]
    return [], []


def _ssh_asset(line_bytes: bytes, rel: str, line: int) -> tuple[list[CryptoAsset], list[dict[str, str]]]:
    try:
        key = serialization.load_ssh_public_key(line_bytes)
    except (ValueError, TypeError):
        return [], [{"file": rel, "format": "ssh", "reason": "unparseable ssh public key"}]
    return [classify(_public_key_asset(key, rel, line, "ssh", material_type="public-key"))], []
