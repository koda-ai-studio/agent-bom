### Fixed

- Detect silent PostgreSQL connections in pooled sessions and keep audit storage, caller lookups and budget checks off the event loop during recovery.
- Retry broken connections once during tenant setup. Keep recording gateway decisions locally during a stalled audit send without relaxing pre-execution acknowledgement.
- Respect a positive application pool maximum even when it is below the default minimum.
- Recover addressed graph reads and keyed gateway audit submissions across short PostgreSQL interruptions while retaining strict receipt checks.
