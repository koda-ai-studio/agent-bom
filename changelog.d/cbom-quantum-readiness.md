### Added
- Project scans inventory cryptography: crypto API calls in Python (`cryptography`, `hashlib`, `ssl`, PyCryptodome, liboqs) and JS/TS (Node `crypto`, WebCrypto, `node-forge`, `@noble`), certificates and public keys in PEM, DER and SSH files, and resolved crypto libraries with whether that version offers ML-KEM, ML-DSA or SLH-DSA. Every item carries its file and line. Private keys are never loaded or decrypted; encrypted keys and PKCS#12 bundles are reported as present and unreadable, and JKS keystores as unsupported.
- `QUANTUM_READINESS` findings (source `CRYPTO_SCAN`): `weak-now` (MD5, SHA-1, DES/3DES, ECB, constant IVs, RSA under 2048 bits, TLS 1.0/1.1) at medium and `vulnerable-to-quantum` (RSA, DSA, DH, elliptic-curve schemes) at low. They reach `/v1/findings`, the Findings page, JSON, SARIF and MCP filters, and never fail `--fail-on-severity`. Post-quantum and hybrid use stays informational.
- CycloneDX output carries a CBOM: `cryptographic-asset` components with `cryptoProperties` for algorithms, certificates, keys and protocols, linked to the files that use them and the libraries that provide them.
- A hand-labelled crypto accuracy corpus for Python and JS/TS joins the scanner accuracy baseline.

### Docs
- Scanning and SBOM docs describe the crypto inventory, the readiness classes, the CBOM shape and what is out of scope for now: Go and Java source, TLS probing and a dashboard view.
