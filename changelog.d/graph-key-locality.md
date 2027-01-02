### Changed

- Use the scoped adjacency indexes for SQLite graph endpoints and avoid maintaining duplicate global endpoint lookups. Keep both directions of traversal.
- Group new SQLite graph keys by tenant and snapshot. Existing deployments can create a verified copy with the offline graph repacker.
