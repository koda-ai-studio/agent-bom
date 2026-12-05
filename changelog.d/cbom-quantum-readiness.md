### Added
- Project scans inventory cryptography: crypto API calls in Python (`cryptography`, `hashlib`, `ssl`, PyCryptodome, liboqs) and JS/TS (Node `crypto`, WebCrypto, `node-forge`, `@noble`), certificates and public keys in PEM, DER and SSH files, and resolved crypto libraries with whether that version offers ML-KEM, ML-DSA or SLH-DSA. Every item carries its file and line. Private keys are never loaded or decrypted; encrypted keys and PKCS#12 bundles are reported as present and unreadable, and JKS keystores as unsupported.
- `QUANTUM_READINESS` findings (source `CRYPTO_SCAN`): `weak-now` is high for MD5, SHA-1, DES/3DES, RC4 and RSA/DSA/DH under 2048 bits and medium for ECB, constant IVs and TLS 1.0/1.1, and gates `--fail-on-severity`; `vulnerable-to-quantum` (RSA, DSA, DH, elliptic-curve schemes) is low and never gates. They reach `/v1/findings`, the Findings page, JSON, SARIF and MCP filters. Post-quantum and hybrid use stays informational. Type checks such as `isinstance(key, rsa.RSAPublicKey)` are not counted as algorithm use.
- CycloneDX output carries a CBOM: `cryptographic-asset` components with `cryptoProperties` for algorithms, certificates, keys and protocols, linked to the files that use them and the libraries that provide them.
- A hand-labelled crypto accuracy corpus for Python and JS/TS joins the scanner accuracy baseline.

### Docs
- Scanning and SBOM docs describe the crypto inventory, the readiness classes, the CBOM shape and what is out of scope for now: Go and Java source, TLS probing and a dashboard view.
