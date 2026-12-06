"""Quantum-readiness findings get their own Crypto lane and filter by readiness class and algorithm family.

One derivation per number: the lane, the family and the class are computed from
the finding's own evidence by the same functions the list filter, the facet
counts and the crypto summary use, so a count can never disagree with the list
it drills into.
"""

from __future__ import annotations

import pytest

from agent_bom.cbom.families import CRYPTO_FAMILIES, algorithm_family
from agent_bom.cbom.findings import crypto_findings
from agent_bom.evidence.finding_lanes import FINDING_LANES, finding_lane, lane_counts
from agent_bom.finding import Asset, Finding, FindingSource, FindingType
from agent_bom.finding_scope import row_matches_scope


@pytest.mark.parametrize(
    ("algorithm", "family"),
    [
        ("RSA", "rsa"),
        ("ECDSA", "ecc"),
        ("ECDH", "ecc"),
        ("EC", "ecc"),
        ("Ed25519", "ecc"),
        ("Ed448", "ecc"),
        ("X25519", "ecc"),
        ("X448", "ecc"),
        ("DH", "dh"),
        ("DSA", "dsa"),
        ("MD5", "hash"),
        ("SHA-1", "hash"),
        ("SHA3-256", "hash"),
        ("BLAKE2b", "hash"),
        ("AES", "symmetric"),
        ("3DES", "symmetric"),
        ("DES", "symmetric"),
        ("RC4", "symmetric"),
        ("ChaCha20", "symmetric"),
        ("block-cipher", "symmetric"),
        ("ML-KEM", "pq"),
        ("ML-DSA", "pq"),
        ("SLH-DSA", "pq"),
        ("ML-KEM+classical", "pq"),
        ("TLSv1.1", "protocol"),
        ("SSLv3", "protocol"),
        ("unknown", "other"),
        ("", "other"),
    ],
)
def test_every_detected_algorithm_has_exactly_one_family(algorithm: str, family: str) -> None:
    assert algorithm_family(algorithm) == family
    assert family in CRYPTO_FAMILIES


def _row(algorithm: str, readiness: str, **extra: object) -> dict:
    return {
        "id": f"{algorithm}-{readiness}",
        "finding_type": "QUANTUM_READINESS",
        "source": "CRYPTO_SCAN",
        "asset": {"asset_type": "source_file", "name": "app.py"},
        "evidence": {"algorithm": algorithm, "quantum_readiness": readiness},
        **extra,
    }


def test_quantum_readiness_findings_have_their_own_lane() -> None:
    assert "crypto" in FINDING_LANES
    assert finding_lane(_row("RSA", "vulnerable-to-quantum")) == "crypto"
    # An imported row that carries only the source still lands in the lane.
    assert finding_lane({"source": "crypto_scan", "finding_type": "EXTERNAL"}) == "crypto"
    assert finding_lane({"finding_type": "PROMPT_SECURITY", "source": "MCP_SCAN"}) == "other"
    counts = lane_counts([_row("RSA", "weak-now"), {"finding_type": "PROMPT_SECURITY"}])
    assert counts["crypto"] == 1 and counts["other"] == 1


def test_the_lane_filter_selects_only_crypto_rows() -> None:
    assert row_matches_scope(_row("MD5", "weak-now"), {"lane": "crypto"})
    assert not row_matches_scope(_row("MD5", "weak-now"), {"lane": "other"})
    assert not row_matches_scope({"finding_type": "CVE", "cve_id": "CVE-2026-1"}, {"lane": "crypto"})


def test_class_and_family_filters_compose_and_never_match_other_findings() -> None:
    weak_rsa, quantum_ecdh, weak_md5 = _row("RSA", "weak-now"), _row("ECDH", "vulnerable-to-quantum"), _row("MD5", "weak-now")
    cve = {"finding_type": "CVE", "cve_id": "CVE-2026-1", "evidence": {"algorithm": "RSA"}}
    assert [r["id"] for r in (weak_rsa, quantum_ecdh, weak_md5, cve) if row_matches_scope(r, {"crypto_class": "weak-now"})] == [
        "RSA-weak-now",
        "MD5-weak-now",
    ]
    assert [r["id"] for r in (weak_rsa, quantum_ecdh, weak_md5, cve) if row_matches_scope(r, {"crypto_family": "ecc"})] == [
        "ECDH-vulnerable-to-quantum"
    ]
    both = {"crypto_class": "weak-now", "crypto_family": "hash"}
    assert [r["id"] for r in (weak_rsa, quantum_ecdh, weak_md5, cve) if row_matches_scope(r, both)] == ["MD5-weak-now"]
    # No crypto filter: every row passes this predicate.
    assert all(row_matches_scope(r, {}) for r in (weak_rsa, quantum_ecdh, weak_md5, cve))


def test_crypto_findings_record_their_family_for_exports() -> None:
    block = {
        "root": "",
        "assets": [
            {"asset_type": "algorithm", "algorithm": "ECDH", "primitive": "key-agree", "file": "a.py", "line": 3, "api": "ec.ECDH",
             "language": "python", "classification": "vulnerable-to-quantum", "reasons": ["Shor"]},
        ],
    }  # fmt: skip
    [finding] = crypto_findings({"crypto_bom": block})
    assert finding.evidence["algorithm_family"] == "ecc"
    assert finding.to_dict()["lane"] == "crypto"


def test_a_crypto_filter_on_a_non_crypto_finding_object_is_honest_empty() -> None:
    finding = Finding(FindingType.CVE, FindingSource.MCP_SCAN, Asset("pkg", "package"), "high", cve_id="CVE-2026-9")
    assert not row_matches_scope(finding.to_dict(), {"crypto_family": "rsa"})


def test_algorithm_metadata_survives_tier_a_storage_but_paths_do_not() -> None:
    """The hub and every list response keep only Tier A evidence; the crypto filters must still work there."""
    from agent_bom.evidence.policy import EvidenceTier, redact_for_persistence

    evidence = {"rule_id": "cbom/quantum-readiness", "quantum_readiness": "weak-now", "algorithm": "RSA", "algorithm_family": "rsa",
                "variant": "RSA-1024", "primitive": "pke", "key_size": 1024, "curve": "P-256", "parameter_set": "65",
                "padding": "oaep", "file": "svc/keys.py", "reasons": ["RSA key size 1024 is under 2048 bits"]}  # fmt: skip
    stored = redact_for_persistence(evidence, EvidenceTier.SAFE_TO_STORE)
    assert stored == {key: evidence[key] for key in evidence if key not in {"file", "reasons"}}
    row = {"finding_type": "QUANTUM_READINESS", "source": "CRYPTO_SCAN", "evidence": stored}
    assert row_matches_scope(row, {"crypto_class": "weak-now", "crypto_family": "rsa"})
