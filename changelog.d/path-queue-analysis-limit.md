### Fixed
- A populated attack-path queue now says when path analysis was limited, skipped or failed. The notice sits above the workspace and stays visible when the queue is collapsed to read one path, so a capped result (for example an identity that reached more targets than the per-identity cap) no longer reads as the complete list. Previously the status appeared only when the queue was empty.
- The path queue keeps loading against an API that predates compact path pages: when the API rejects `view`, the UI requests the full page instead of failing the investigation.
