### Added
- agent-bom warns when the installed version is named by a published agent-bom security advisory or was yanked from PyPI, and `agent-bom upgrade --check` reports the same status. Set `AGENT_BOM_FAIL_ON_VULNERABLE_SELF=1` in CI to refuse to run an affected version; `upgrade`, `--version` and `--help` still run.

### CI
- Test waits for background scan jobs, report jobs and graph warm-ups use wall-clock deadlines instead of 2-10 s poll counts, which a loaded shared runner outran and bounced unrelated pull requests from the merge queue. Browser tests take one more screenshot after Chromium's transient "Unable to capture screenshot" protocol error; any other screenshot error still fails, and a lint rule keeps new specs on the shared fixture.
