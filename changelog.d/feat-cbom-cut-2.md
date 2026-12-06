### Added
- Quantum-readiness findings have their own **Crypto** lane on the Findings page, and `crypto_class` / `crypto_family` filters on `/v1/findings`, `agent-bom findings list` (with `--lane`), the Python client and the MCP `findings_query` tool.
- **Inventory → Cryptography** lists every crypto asset of the current scans, post-quantum uses included, with cards by algorithm family, class and the agents and MCP servers reached, one filter bar and a paginated table, from the new bounded `GET /v1/findings/crypto-assets`. `GET /v1/findings/crypto-summary` returns the lane's counts by family and class.
- A Python key load (`load_pem_private_key(open("keys/signer.pem").read())` and similar) is resolved to the key file it reads in the scanned tree; the call site takes the key's decoded algorithm and records `key_file`. No key is ever loaded.
- Crypto findings get an `AFFECTS` edge to the MCP server the scan linked them to, only when the agent and server names resolve to exactly one node.

### Changed
- Algorithm metadata on crypto findings (class, algorithm, family, variant, key size, curve, parameter set, padding) is kept in stored evidence; file paths still are not.
