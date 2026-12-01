### Added
- agent-bom warns when the installed version is named by a published agent-bom security advisory or was yanked from PyPI, and `agent-bom upgrade --check` reports the same status. Set `AGENT_BOM_FAIL_ON_VULNERABLE_SELF=1` in CI to refuse to run an affected version; `upgrade`, `--version` and `--help` still run.
