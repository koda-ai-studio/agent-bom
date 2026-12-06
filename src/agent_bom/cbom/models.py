"""Cryptographic asset records produced by the CBOM detectors.

A record never carries key bytes, secret values or private-key material: only
the algorithm, its parameters, where it was seen and, for certificates, the
public metadata a certificate already publishes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class CryptoAsset:
    """One cryptographic algorithm use, certificate, key or protocol setting."""

    asset_type: str  # algorithm | certificate | related-crypto-material | protocol
    algorithm: str  # normalized family, e.g. RSA, ECDSA, SHA-1, AES, ML-KEM, TLSv1.0
    primitive: str  # CycloneDX primitive: signature, pke, hash, block-cipher, key-agree, kem, ...
    file: str
    line: Optional[int]
    api: str  # the call or file format that evidences the use
    language: str  # python | javascript | typescript | pem | der | ssh | pkcs12 | jks
    key_size: Optional[int] = None
    curve: Optional[str] = None
    mode: Optional[str] = None
    padding: Optional[str] = None
    parameter_set: Optional[str] = None
    static_iv: bool = False
    non_security_use: bool = False
    non_security_reason: Optional[str] = None
    library: Optional[str] = None  # package that implements the call, when known
    classification: str = ""
    reasons: list[str] = field(default_factory=list)
    certificate: Optional[dict[str, Any]] = None
    material_type: Optional[str] = None  # public-key | private-key | certificate | keystore
    readable: bool = True
    unreadable_reason: Optional[str] = None
    key_file: Optional[str] = None  # key or certificate file a load call reads, when resolved in the scanned tree

    @property
    def variant(self) -> str:
        """Algorithm with the parameters that define its strength, e.g. ``RSA-2048`` or ``AES-ECB``."""
        parts = [self.algorithm]
        if self.parameter_set:
            parts.append(self.parameter_set)
        elif self.key_size:
            parts.append(str(self.key_size))
        if self.curve:
            parts.append(self.curve)
        if self.mode:
            parts.append(self.mode.upper())
        return "-".join(parts)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["variant"] = self.variant
        return {key: value for key, value in data.items() if value not in (None, [], "")}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CryptoAsset":
        known = {name for name in cls.__dataclass_fields__}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass
class CryptoScanResult:
    """Everything one CBOM scan found, plus what it could not cover."""

    root: str = ""
    assets: list[CryptoAsset] = field(default_factory=list)
    libraries: list[dict[str, Any]] = field(default_factory=list)
    files_scanned: int = 0
    warnings: list[str] = field(default_factory=list)
    unsupported: list[dict[str, str]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for asset in self.assets:
            out[asset.classification] = out.get(asset.classification, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "counts": self.counts(),
            "assets": [asset.to_dict() for asset in self.assets],
            "libraries": list(self.libraries),
            "warnings": list(self.warnings),
            "unsupported": list(self.unsupported),
        }
