"""CBOM end to end: project walk -> side block -> unified findings, lanes, CycloneDX, library table."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent_bom.cbom.libraries import library_pq_status
from agent_bom.cbom.scanner import scan_crypto
from agent_bom.finding import FindingSource, FindingType
from agent_bom.finding_scope import finding_class_for_row, security_domain_for
from agent_bom.models import Agent, AgentType, AIBOMReport, MCPServer, Package
from agent_bom.output.cyclonedx_fmt import to_cyclonedx

FIXTURES = Path(__file__).parent / "fixtures"


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / "server").mkdir(parents=True)
    (root / "server" / "keys.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa, x25519\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "x = x25519.X25519PrivateKey.generate()\n"
        "h = hashlib.sha256(b'x')\n"
    )
    (root / "web.ts").write_text("import { createHash } from 'node:crypto';\ncreateHash('sha1');\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_x.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svc.invalid")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    (root / "server" / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return root


def _report(root: Path, *, working_dir: str | None = None) -> AIBOMReport:
    packages = [
        Package(name="cryptography", version="47.0.0", ecosystem="pypi"),
        Package(name="requests", version="2.33.0", ecosystem="pypi"),
    ]
    server = MCPServer(name="keysvc", command="python", packages=packages, working_dir=working_dir)
    report = AIBOMReport(agents=[Agent(name="desk", agent_type=AgentType.CUSTOM, config_path="cfg.json", mcp_servers=[server])])
    result = scan_crypto(root, packages=packages)
    report.ai_inventory_data = {"crypto_bom": result.to_dict()}
    return report


def test_scan_walks_source_and_certs_and_skips_tests(tmp_path: Path):
    result = scan_crypto(_project(tmp_path))
    files = {a.file for a in result.assets}
    assert files == {"server/keys.py", "web.ts", "server/tls.crt"}
    assert result.counts() == {"weak-now": 2, "vulnerable-to-quantum": 2, "not-affected": 1}
    assert result.warnings == []


def test_findings_reach_the_unified_stream_with_lane_and_domain(tmp_path: Path):
    report = _report(_project(tmp_path))
    findings = [f for f in report.to_findings() if f.finding_type is FindingType.QUANTUM_READINESS]
    by_variant = {f.evidence["variant"]: f for f in findings}
    assert set(by_variant) == {"RSA-1024", "X25519", "SHA-1", "RSA-2048"}
    weak = by_variant["RSA-1024"]
    assert weak.severity == "high" and weak.evidence["quantum_readiness"] == "weak-now"
    assert by_variant["SHA-1"].severity == "high"
    assert weak.evidence["file"] == "server/keys.py" and weak.evidence["line"] == 3
    assert "CWE-326" in weak.cwe_ids
    quantum = by_variant["X25519"]
    assert quantum.severity == "low" and "harvest" in " ".join(quantum.evidence["rank_basis"])
    assert by_variant["RSA-2048"].evidence["certificate"]["self_signed"] is True
    assert all(f.source is FindingSource.CRYPTO_SCAN for f in findings)
    row = {"finding_type": "QUANTUM_READINESS", "source": "CRYPTO_SCAN", "evidence": weak.evidence, "asset": {"asset_type": "source_file"}}
    assert finding_class_for_row(row) == "misconfiguration"
    assert security_domain_for(FindingSource.CRYPTO_SCAN, FindingType.QUANTUM_READINESS, weak.evidence) == "aspm"
    from agent_bom.evidence.finding_lanes import finding_lane

    assert finding_lane(row) == "crypto"
    assert report.total_vulnerabilities == 0


def test_reach_link_only_when_file_is_inside_an_mcp_server(tmp_path: Path, monkeypatch):
    root = _project(tmp_path)
    monkeypatch.setattr(MCPServer, "is_mcp_surface", property(lambda self: True))
    linked = _report(root, working_dir=str(root / "server"))
    findings = {f.evidence["variant"]: f for f in linked.to_findings() if f.finding_type is FindingType.QUANTUM_READINESS}
    assert findings["RSA-1024"].affected_servers == ["keysvc"] and findings["RSA-1024"].affected_agents == ["desk"]
    assert findings["SHA-1"].affected_servers == []  # web.ts is outside the server directory
    unlinked = {f.evidence["variant"]: f for f in _report(root).to_findings() if f.finding_type is FindingType.QUANTUM_READINESS}
    assert findings["RSA-1024"].risk_score > unlinked["RSA-1024"].risk_score


def test_only_weak_now_findings_reach_the_severity_gate(tmp_path: Path):
    from agent_bom.cli.agents._post import _gate_findings

    gated = [f for f in _gate_findings(_report(_project(tmp_path))) if f.finding_type is FindingType.QUANTUM_READINESS]
    assert sorted(f.evidence["variant"] for f in gated) == ["RSA-1024", "SHA-1"]
    assert {f.evidence["quantum_readiness"] for f in gated} == {"weak-now"}


@pytest.mark.parametrize(
    ("line", "severity"),
    [
        ("Cipher(algorithms.AES(k), modes.ECB())", "medium"),
        ("Cipher(algorithms.AES(k), modes.CBC(b'0' * 16))", "medium"),
        ("Cipher(algorithms.TripleDES(k), modes.CBC(iv))", "high"),
        ("hashlib.md5(b'x')", "high"),
        ("rsa.generate_private_key(public_exponent=65537, key_size=1024)", "high"),
    ],
)
def test_weak_now_severity_policy(tmp_path: Path, line: str, severity: str):
    root = tmp_path / "p"
    root.mkdir()
    (root / "m.py").write_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n" + f"x = {line}\n"
    )
    report = AIBOMReport(agents=[])
    report.ai_inventory_data = {"crypto_bom": scan_crypto(root).to_dict()}
    (finding,) = [f for f in report.to_findings() if f.finding_type is FindingType.QUANTUM_READINESS]
    assert finding.severity == severity


def test_sarif_and_json_carry_the_weak_now_severity(tmp_path: Path):
    from agent_bom.output.json_fmt import to_json
    from agent_bom.output.sarif import to_sarif

    report = _report(_project(tmp_path))
    rows = {r["evidence"]["variant"]: r for r in to_json(report)["findings"] if r["finding_type"] == "QUANTUM_READINESS"}
    assert rows["RSA-1024"]["severity"] == "high" and rows["X25519"]["severity"] == "low"
    results = [r for run in to_sarif(report)["runs"] for r in run["results"]]
    crypto = [r for r in results if "server/keys.py" in json.dumps(r.get("locations", []))]
    levels = {r["message"]["text"].split(":")[0]: r["level"] for r in crypto}
    assert "error" in levels.values()


def _cli_scan(tmp_path: Path, monkeypatch, source: str) -> int:
    from click.testing import CliRunner

    from agent_bom.cli import main

    root = tmp_path / "gate"
    root.mkdir(parents=True)
    (root / "app.py").write_text(source)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    args = ["scan", "--offline", "--reproducible", "--no-auto-update-db", "--no-scan", "-q", "-p", str(root)]
    result = CliRunner().invoke(main, [*args, "--fail-on-severity", "high", "-f", "json", "-o", str(tmp_path / "o.json")])
    return result.exit_code


def test_cli_fail_on_severity_gates_weak_now_only(tmp_path: Path, monkeypatch):
    weak = "import hashlib\ndigest = hashlib.md5(b'payload')\n"
    quantum = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n"
    assert _cli_scan(tmp_path / "a", monkeypatch, weak) == 1
    assert _cli_scan(tmp_path / "b", monkeypatch, quantum) == 0


def _validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    names = ["cyclonedx-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"]
    schemas = [json.loads((FIXTURES / name).read_text()) for name in names]
    registry = Registry().with_resources([(schema["$id"], Resource.from_contents(schema)) for schema in schemas])
    return Draft7Validator(schemas[0], registry=registry)


@pytest.mark.parametrize("spec", ["1.6", "1.7"])
def test_cyclonedx_cbom_components_are_schema_valid_and_linked(tmp_path: Path, spec: str):
    doc = to_cyclonedx(_report(_project(tmp_path)), spec_version=spec)
    errors = [f"{e.json_path}: {e.message}" for e in _validator().iter_errors(doc)]
    assert errors == []
    crypto = {c["bom-ref"]: c for c in doc["components"] if c["type"] == "cryptographic-asset"}
    rsa_weak = next(c for c in crypto.values() if c["name"] == "RSA-1024")
    assert rsa_weak["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "1024"
    assert rsa_weak["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] == 80
    assert rsa_weak["evidence"]["occurrences"] == [
        {"location": "server/keys.py", "line": 3, "symbol": rsa_weak["evidence"]["occurrences"][0]["symbol"]}
    ]
    assert {"name": "agent-bom:quantum-readiness", "value": "weak-now"} in rsa_weak["properties"]
    cert = next(c for c in crypto.values() if c["cryptoProperties"]["assetType"] == "certificate")
    props = cert["cryptoProperties"]["certificateProperties"]
    assert props["signatureAlgorithmRef"] in crypto and props["subjectPublicKeyRef"] in crypto
    assert props["subjectName"] == "CN=svc.invalid"
    deps = {d["ref"]: d for d in doc["dependencies"]}
    file_ref = next(c["bom-ref"] for c in doc["components"] if c["type"] == "file" and c["name"] == "server/keys.py")
    assert rsa_weak["bom-ref"] in deps[file_ref]["dependsOn"]
    pkg = next(c for c in doc["components"] if c.get("name") == "cryptography" and c["type"] == "library")
    assert rsa_weak["bom-ref"] in deps[pkg["bom-ref"]]["provides"]
    pkg_props = {p["name"]: p["value"] for p in pkg["properties"]}
    assert pkg_props["agent-bom:crypto-library"] == "true" and pkg_props["agent-bom:pq-algorithms-status"] == "not-in-this-version"


def test_library_pq_status_table():
    assert library_pq_status("pypi", "cryptography", "48.0.0")["pq_algorithms"] == ["ML-DSA", "ML-KEM"]
    assert library_pq_status("pypi", "cryptography", "47.0.0")["pq_status"] == "not-in-this-version"
    assert library_pq_status("pypi", "pycryptodome", "4.1.0")["pq_algorithms"] == ["ML-DSA"]
    assert library_pq_status("pypi", "PyCryptodome", None)["pq_status"] == "unknown-version"
    assert library_pq_status("npm", "@noble/post-quantum", "0.1.0")["pq_status"] == "available"
    assert library_pq_status("npm", "node-forge", "1.3.1")["pq_status"] == "none-recorded"
    assert library_pq_status("pypi", "requests", "2.0") is None


def test_no_crypto_block_means_no_findings_and_no_components():
    report = AIBOMReport(agents=[])
    assert [f for f in report.to_findings() if f.finding_type is FindingType.QUANTUM_READINESS] == []
    assert not [c for c in to_cyclonedx(report)["components"] if c["type"] == "cryptographic-asset"]
