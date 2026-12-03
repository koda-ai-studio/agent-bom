### Added
- A scan whose report goes to a file now ends with its top risks beside its top fixes: exposed secrets in MCP configs and what an agent can reach (`claude-desktop → github → GITHUB_PERSONAL_ACCESS_TOKEN`), each with its first fix step. Before, a scan with no CVE fix ended at the report path even when it found a critical exposed secret.
- Claude Code discovery reads the MCP servers of plugins enabled in `~/.claude/settings.json`, from each installed plugin's `.mcp.json` and `.claude-plugin/plugin.json`. Only files under `~/.claude/plugins` are read.

### Changed
- Every online scan scores its CVEs with EPSS, not only `--enrich`. It asks FIRST only for CVE IDs the local cache does not already score, in bounded batches with a 15-second budget, and never fails the scan. Offline it reads the local cache only. `AGENT_BOM_EPSS_DEFAULT_JOIN=cache` keeps it local and `off` disables it. On an 11-package sample, a default scan went from 0 to 150 of 151 CVEs scored, at 8.4 s instead of 41 s with `--enrich`.
- MCP schema-risk titles read `MCP schema risk <rule> on <tool> (<property>)`. Finding IDs are unchanged.

### Fixed
- Tools listed by name only in the Docker MCP Toolkit catalog no longer raise `MCP-TOOL-07-weak-description`; the catalog carries descriptions for 5 of its 3,844 tools, so every enabled Docker server produced one false low finding per tool.
- A schema-risk title for a tool named like a credential (`browser_press_key`, `get_api_key`) no longer prints its rule as `<redacted>`.

### Security
- The `--dry-run` data audit and PERMISSIONS.md said MCP env values are never read. They are read in memory to tell a literal secret from a `${VAR}` reference; they are never stored, logged, shown or sent. The wording now says so.
