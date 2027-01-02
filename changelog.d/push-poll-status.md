### Fixed

- Poll the tenant-scoped job status column directly on SQLite and PostgreSQL without parsing the report on every pending receipt. SQLite reuses a read-only connection on each polling thread.
