### Added
- agent-bom warns when the installed version is named by a published agent-bom security advisory or was yanked from PyPI, and `agent-bom upgrade --check` reports the same status. Set `AGENT_BOM_FAIL_ON_VULNERABLE_SELF=1` in CI to refuse to run an affected version; `upgrade`, `--version` and `--help` still run.

### CI
- Gateway stream cursor handoff tests drain retained events under a controlled clock, including slow ledger reads, without turning the content contract into a 250 ms throughput requirement.
- Test waits for background scan jobs, report jobs and graph warm-ups use wall-clock deadlines instead of 2-10 s poll counts, which a loaded shared runner outran and bounced unrelated pull requests from the merge queue. Browser tests take one more screenshot after Chromium's transient "Unable to capture screenshot" protocol error; any other screenshot error still fails, and a lint rule keeps new specs on the shared fixture.

### Security
- The dashboard's build tooling now resolves minimatch 11.0.8 (GHSA-c859-jr93-m5j4, GHSA-cf2h-pxjq-68xw, GHSA-hqmv-qgp3-jx75) and ws 8.23.1 (GHSA-37g9-w4hg-h9qr); both are build- and Storybook-time dependencies that the published package and images do not ship (#6448).
