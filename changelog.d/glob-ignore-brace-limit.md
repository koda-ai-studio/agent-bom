### Security
- The dashboard's build tooling now uses glob 14.0.6 and minimatch 11.0.5, which apply the brace-expansion limit to `ignore` patterns as well as the search pattern (GHSA-qxr8-q827-836c, a medium-severity advisory in build-time dependencies; the published package and images do not run glob) (#6446).
- The dashboard's lint tooling now resolves cross-spawn 7.1.2 (GHSA-ghv9-86vm-4v8m, fixed in 7.1.0; build-time only) (#6446).

### CI
- The ingest responsiveness budget no longer treats the slowest read as its 95th percentile when an ingest finishes in under 20 reads; that read stays held to twice the budget. The reference-caption layout check waits for the animated fit to settle before measuring.
