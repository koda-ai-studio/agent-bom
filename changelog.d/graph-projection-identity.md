### Fixed

- Replacing a SQLite graph database at the same path now starts with a fresh graph cache. A restarted worker can still use a previous generation from the same database while rebuilding.
