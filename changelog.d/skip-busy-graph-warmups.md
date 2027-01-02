### Fixed

- Defer optional dashboard cache work when graph builds stay busy past the wait limit. Findings now share the same memory and concurrency guard as other dashboard views. The first request can still load a cold view.
