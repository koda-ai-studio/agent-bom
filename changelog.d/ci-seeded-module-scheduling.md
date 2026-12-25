### Changed

- Keep expensive read-only graph suites on one worker per module, exercise mocked IAM polling without wall-clock sleeps, and use up to four browser workers outside isolated paint checks.
- List browser tests once per build and validate the shared shard plan before running it. Probe Chromium before installing extra system libraries for product captures.
