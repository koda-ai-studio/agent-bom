### Added

- Project quickstart accepts `--run --open` for the default local tenant, opening the verified scan's graph after retaining its activation receipt. Partial scans keep exit status 1; non-default tenants use the authenticated manual handoff.

### Fixed

- Published first-run verification controls the server interpreter directly during restart and retains restarted-server logs for diagnosis.
