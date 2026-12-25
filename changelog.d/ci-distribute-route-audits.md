### Changed

- Spread both themes of the route accessibility audit across browser workers and reuse isolated module fixtures for read-only dashboard tests.
- Reuse incremental TypeScript metadata from main while rebuilding the standalone UI and rerunning its checks on every applicable change.
- Isolate MCP graph parity checks from prior local scans and limit browser checkouts to the build, test and fixture inputs.
- Schedule full Python checks across 18 runners, keep shared snapshot reads on one worker per module and batch independent read-only demo checks.
