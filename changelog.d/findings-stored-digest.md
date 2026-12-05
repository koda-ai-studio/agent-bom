### Upgrade notes
- New Postgres migration `20261205_01` adds `scan_finding_digests` (tenant RLS, removed with its job by trigger); downgrade drops it. SQLite creates the table on start.

### Fixed
- An ingest child no longer outlives an API that is killed while the child is still starting: the child now watches the API pid it was handed, from before its import.

### Performance
- Each ingest stores the scan's projected findings beside its job row in the same transaction (196 KB beside a 1.86 MB payload, 0.74 s to build on a 5,000-agent estate), and the API reads it instead of decoding the report. Jobs stored before this release, or without a digest, fall back to the decode, logged once per process. After each push the API also folds the default findings view in the background, and the posture precompute waits for requests to pause. On the 5,000-agent estate the first findings read after an ingest went from 860 ms to 49 ms and the warm p95 from 69–161 ms to 52 ms (local SQLite qualification lane).
