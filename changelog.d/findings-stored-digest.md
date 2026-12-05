### Upgrade notes
- New Postgres migration `20261205_01` adds `scan_finding_digests` (tenant RLS, removed with its job by trigger); downgrade drops it. SQLite creates the table on start.

### Fixed
- An ingest child no longer outlives an API that is killed while the child is still starting. The child used to read its parent's pid only after a multi-second import, so an API killed meanwhile left it running indefinitely; it now watches the API pid the pool hands it, from before the import.

### Performance
- Each ingest stores the scan's projected findings beside its job row in the same transaction (196 KB beside a 1.86 MB payload, 0.74 s to build on a 5,000-agent estate), and the API reads it instead of decoding the report. Jobs stored before this release, or without a digest, fall back to the decode, logged once per process. After each push the API also folds the default findings view in the background, and the posture precompute waits for requests to pause. On the 5,000-agent estate in the GitHub qualification run, the first findings read after an ingest went from 1,310 ms to 49 ms on SQLite (48 ms on Postgres), and the warm p95 from 589 ms to 49 ms (51 ms on Postgres).
