### Added
- `docs/HOW_IT_WORKS.md` explains the product on one page: the scan pipeline and the module behind each stage, which parts are optional, three design decisions with their measurements, and the security model. The README links it from the top.
- `python scripts/bench/quick_bench.py` measures CLI cold start, an offline demo scan, and the in-process graph engine at 100k nodes (or `--nodes 1000000`) in about a minute, with no network, database or server.

### Changed
- `agent-bom --help` lists deployment plumbing (`proxy-bootstrap`, `sidecar-injector`, `audit-drain-dlq`, `teardown`, `verify-remediation`, `interactive`, `completions`) on one footer line instead of a row each. Every command still runs and keeps its own `--help`.
