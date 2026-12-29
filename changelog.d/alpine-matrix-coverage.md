### Changed

- Split full Alpine compatibility checks into the same 24 partitions as the nightly Python matrix. At most four Alpine jobs run concurrently. Pull requests retain the single compatibility subset.
- Check that Chromium launches before installing system packages for runtime acceptance. Verify the browser again after any fallback install.
- Bound the first CodeQL checkout and require the event commit before either language analysis runs.
