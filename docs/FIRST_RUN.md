# First Run Guide

Scan a repository, inspect the affected agent and package, apply a reviewed fix,
then rescan the same scope. No account or control plane is required.

For individual use, the report and a verified fix are the complete starting
workflow. You do not need to configure compliance frameworks, an identity
provider, PostgreSQL or a shared dashboard. Framework mappings may appear as
context in findings; they do not require a governance program or establish
certification.

Add a CI gate when you want repeatable checks. Add a shared control plane when
you need retained scans and team review. See the
[deployment chooser](../site-docs/deployment/overview.md#choose-your-workflow)
for the optional team and organization paths.

**Investigating through an assistant?** Follow the
[three MCP workflows](MCP_SERVER.md): find affected agents, inspect an
exposure path's receipts, and compare retained scans. The credential-free
example saves actual MCP responses and measures time to the first useful result.

**Hosting the control plane?** See [`DEPLOY_PLATFORM.md`](DEPLOY_PLATFORM.md) —
`scripts/deploy/install.sh pilot` for local Docker, or EKS/AKS/GKE/Snowflake
paths with read-only cloud connect.

## 0. One command to see value

With [uv installed](https://docs.astral.sh/uv/getting-started/installation/), see
what the AI tools on this machine can reach:

```bash
uvx agent-bom scan -f html -o agent-bom-report.html
```

This reads the agent configuration files in known client locations (Claude
Desktop and Claude Code, Cursor, Codex and others; `uvx agent-bom scan --dry-run`
lists every file first) and scans the MCP servers they run. To inspect one
repository instead, run this from its root:

```bash
uvx agent-bom scan . -f html -o agent-bom-report.html
```

Open `agent-bom-report.html` for inventory, prioritized findings, recorded
exposure paths, fix guidance and coverage warnings. When any finding has a fix,
the terminal also ends with the top three fixes from the same remediation plan
and the `--remediate remediation.md` command that writes all of them. The repository scan covers only the
selected project (packages, MCP configuration, secrets and personal data,
skills and IaC) and does not read agent configuration elsewhere on the machine.
Do not add `--no-discover` here: it also turns off the project's secret,
personal-data, skill, dataset and training-pipeline scanning.
No MCP configuration in the project means agent/tool relationships may be
unavailable, while package inventory and advisory findings remain useful.
Use an explicit inventory or project MCP configuration to add that context.
Start with the highest-severity finding:
identify its agent/MCP server and package, review the recommended fix, update
the dependency and lockfile, and rerun `uvx agent-bom scan .` in the same directory.
A changed result verifies only the checks and scope named in that scan.

For example, the bundled demo links `langchain-service` to
`langchain@0.0.150` and CVE-2023-36258, with an upgrade recommendation of
`>=0.0.247`. That is labeled sample evidence, not a scan of your repository.
The [annotated output below](#annotated-demo-output) explains the recorded
exposure path; use your own report's fix version when changing a real project.

Working through a configured coding assistant? Use the existing
[`checkup` workflow](../README.md#integrations) for a verdict and the top three
fixes, then its `fix` workflow to review a remediation and rescan. These are
assistant workflows, not extra CLI commands.

### What this scan does and does not establish

- Discovered inventory and advisory matches describe the inspected files and
  available vulnerability data. Zero findings do not prove a project is secure.
- Read coverage warnings beside the verdict. An unavailable scanner, unreadable
  input, or missing offline database can leave the assessment incomplete.
- In a terminal, a large repository is analysed under a budget so the first
  scan returns quickly: code analysis stops after 500 source files and the
  secret and AI-component scans after 1,000 files each. The console and report
  say so, the scan exits non-zero as incomplete, and
  `agent-bom scan . --full-analysis` reads every file. CI jobs, piped output,
  gates such as `--fail-on-severity` and machine formats such as SARIF always
  analyse every file; add `--quick` to opt a CI job into the budget.
- Recorded agent, tool and credential relationships help prioritize review;
  they do not prove exploitation, successful credential use, or effective access.
- A dependency upgrade can remove an advisory match. Verify it by rescanning;
  it does not establish compliance or complete application security.

Retain the HTML report for comparison after a fix. To read the report in the
terminal instead, omit `-f html -o agent-bom-report.html`. JSON and SARIF exports
are also available. A partial scan still writes the report; inspect its coverage
warnings before interpreting the findings.

If you prefer pip, install `agent-bom` in a virtual environment and use the same
commands without the `uvx` prefix:

```bash
pip install agent-bom
agent-bom scan .
```

The remaining examples use that installed command. Run
`agent-bom db update --source osv` first for offline package scans. The OSV
all-ecosystems archive can exceed 1 GB, may take several minutes, and shows
live progress with the exact total when the server supplies it. Repeat syncs
download the archive again before updating advisory IDs. Use the broader
`agent-bom db update` for distro/image, exploit-probability, and
known-exploited-vulnerability feeds.

An offline repository scan with a missing, empty, or unreadable advisory
database fails closed with status `1`. When an output path is requested, the
artifact is still written with `scan_run.outcome: partial` and the unavailable
coverage named; it must not be interpreted as a clean zero-finding result.

## 1. Run the release-pinned demo

For an installation check in a restricted or disconnected environment, run:

```bash
agent-bom doctor --offline
agent-bom --agent-mode doctor --offline > readiness.json
```

This inspects local configuration, installed tools and SDK metadata without OSV
or Postgres connections. The JSON artifact reports `readiness_scope: local_only`
and `checks_passed` for the checks performed. `ready` remains `false`: skipped
network and database probes do not establish full readiness. Visible SDK and
provider API warnings count toward the summary. Configured credentials are
presence checks, not authenticated-provider evidence. When connections are
available, run `agent-bom doctor` to check OSV and any configured Postgres database.
The scan-cache check opens the selected `AGENT_BOM_SCAN_CACHE` file (or the
state-directory default) read-only. An unreadable, locked or incompatible cache
produces a warning; it is never repaired or deleted by diagnostics. Check the
configured path and file permissions, preserve the file before repair, then run
`agent-bom doctor --offline` again. A readable cache does not establish write
access or the freshness of its individual entries.

For a reproducible scan artifact while offline, continue with the demo below.

The sample deliberately contains blocking findings, so status `1` is expected.
It is not a scanner crash; the printed report is complete and the status is the security verdict.

```bash
agent-bom scan --demo --offline
```

The CLI behaves like the same security gate used in CI. Offline mode also limits
enrichment to bundled demo evidence.
After reviewing the sample, run `agent-bom scan .` against your own repository.

Use this when you need reproducible output — for example a screenshot or a bug
report. The package versions and advisory-backed ranges are curated in code and
guarded by tests, so it does not depend on fabricated CVEs or a machine-specific
local DB. Everyday scans should use `agent-bom scan .` (section 0) instead.

### Annotated demo output

The demo is intentionally noisy enough to prove value without scanning a
private repo. Current source output includes these excerpts (installed-release output may differ):

```text
  Security posture:   CRIT  7   HIGH  11   MED   7   LOW   26 · all finding categories
  5 agents · 10 servers · 23 packages
DISCOVER | Agents
  Agent                Type              Servers    Pkgs    Creds    CVE hits
  langchain-service    custom                  2       4        4        4
  claude-desktop       claude-desktop          2       6        3        5
ANALYZE | Critical Details
  CVE-2023-36258 · langchain@0.0.150 · CRITICAL
  Fix: upgrade to ≥ 0.0.247
  Blast: langchain-service → llm-orchestrator-server → ANTHROPIC_API_KEY, OPENAI_API_KEY
ANALYZE | Graph & Policy Findings (36 occurrences · 20 groups)
   CRIT  COMBINATION AI agent can reach a credential or privileged tool
      langchain-service → llm-orchestrator-server → ANTHROPIC_API_KEY (+3 more)
   HIGH  PROMPT_SECURITY No verified agent identity observed in MCP configuration
   MED   PROMPT_SECURITY Long-lived static credential on MCP server
```

Package-CVE findings and graph/policy findings have different scopes. Use
`finding_summary.by_type` in the JSON report when comparing categories; counts
can change with the installed release. The excerpt above is checked against
current source output.

What to look for:

| Output | Meaning | Why it matters |
|---|---|---|
| `Demo mode` | Uses the bundled curated sample instead of your workstation config. | The first run is reproducible and safe to share in a bug report or sales demo. |
| `Offline mode` | Uses the bundled demo advisory DB and no network calls. | The command does not depend on live OSV/GHSA/network availability or a pre-synced local DB. |
| `5 agent(s)` | Loads sample **AI client/host** surfaces plus service agents. | Findings are tied to AI clients and agents, not only package names. |
| `23 packages` | Extracts Python and npm package evidence behind MCP servers. | The scan proves supply-chain inventory before reporting risk. |
| `15 vulnerabilities` | Matches vulnerable demo package versions against curated advisory-backed ranges. | The findings are advisory-backed; they are not invented demo rows. |
| severity summary | Groups findings by critical/high/medium/low. | Operators can immediately prioritize the highest-risk fixes. |
| `5 agents · 10 servers · 23 packages` | Prints a compact inventory summary. | The same evidence can move into JSON, SARIF, SBOM, HTML, graph, or dashboard workflows. |

The critical detail view names the affected package, fix, and recorded associations:

```text
CVE-2023-36258 · langchain@0.0.150 · CRITICAL
Fix: upgrade to ≥ 0.0.247
Blast: langchain-service → llm-orchestrator-server → ANTHROPIC_API_KEY, OPENAI_API_KEY

CVE-2023-4863 · pillow@9.0.0 · HIGH
Fix: upgrade to ≥ 10.0.1
Blast: data-pipeline → etl-server → GCS_SERVICE_ACCOUNT_KEY
```

Credential references are environment variable names, not secret values.
Recorded graph relationships do not establish execution or successful data access.

The most useful next command is usually a structured export:

```bash
agent-bom scan --demo --offline -f json -o /tmp/agent-bom-demo.json
```

Use that JSON to push the same evidence into a control plane, inspect the graph,
or attach deterministic output to an issue.

## Activate your own project in the dashboard

For an existing control plane, open **Overview → Get started** or **Connect → Get started**.
Overview keeps a compact setup prompt above the risk summary; the dedicated
Get started page contains the complete guide and browser-only report preview. Choose
an explicit scan target, connect a supported source, or expand **Show project
command** to send a project from your machine. The local command requires the
deployment's ingestion URL and a push-capable key supplied through your secret
manager; it never embeds credentials in the copied command. Confirm the push
succeeded and inspect the stored scan in Findings.

Start your investigation with the collected inventory and coverage, open a
finding to understand its component and conditional impact, then review a fix
and rescan the same target. Connection verification is not collection, and
browser-only report preview does not populate the control-plane graph.

To start a separate local dashboard from your own project:

```bash
pip install 'agent-bom[ui]'
agent-bom quickstart --project /path/to/repository --dry-run
agent-bom quickstart --project /path/to/repository --run --open
```

The project lane reads the selected repository's manifests, lockfiles and MCP
configuration with ambient machine discovery disabled. It does not install
project dependencies, write sample files, apply fixes or start a gateway.
The normal scan advisory services are used; `--offline` instead inventories
the project with package-CVE lookup skipped. Inventory alone is not a clean
security verdict. Review `scan_run` and `coverage_warnings` in the report.

Each run creates a new private directory under
`$AGENT_BOM_STATE_DIR/activations/` (default `~/.agent-bom/activations/`).
`--evidence-dir /path/to/new-directory` selects an explicit destination.
Evidence, state and database paths must be outside the project; existing
evidence directories are never overwritten. The directory contains:

- `report.json`: the scan's original JSON evidence.
- `activation.json`: the exact scan ID, tenant, verified graph counts, report
  SHA-256, database locations and scan-specific Findings/Investigation links.

Open **Investigation** from the receipt. On a ranked agent → MCP server →
credential → finding path, choose **Trace credential exposure** to check
the selected binding. Switch references to see which server needs each key.
**Inspect recorded relationships** shows the scan and finding IDs.
Follow **Open finding → Remediation**, then rescan the same project into
a new directory and compare the references. A removed reference does not
establish token revocation. If the binding cannot be verified, review the
recorded hops and coverage before changing access.

For cloud inventory, choose **Investigation → Trace access** in the connected
dashboard. Search for a resource and select **Incoming** to see recorded
paths into it. Select a role and switch to **Outgoing** to inspect other
destinations. **Configuration** separates deployment and dependency links
from access relationships. Inspect **Source evidence** and **Target findings**
before changing a grant. Check policy conditions and denies at the provider.
A limited result, missing link or modeled relationship cannot establish actual
access. Rescan the same scope after a change and review alternate paths.

For Azure and GCP, select **Bindings** to see direct role assignments from a
fresh provider snapshot. Choose a project or subscription and **Incoming**,
or a principal and **Outgoing**. Expand **Assignment references** for the role
and binding IDs. A policy scope can appear even when the underlying asset
was outside inventory coverage. **Defend** gives a read-only review step.
Confirm conditions, denies and permitted callers at the provider before
narrowing a role. Bindings never count as effective access or runtime use.
Older snapshots need a new scan to populate this view.

An activation receipt is written only after the exact graph and scan report
are read back from both configured databases. A partial scan with exit status
1 can activate retained evidence: the receipt records `scan_outcome: partial`,
the handoff warns about incomplete coverage, and the command still exits 1.
Failed scans or unverifiable graph/job writes retain available evidence without
a receipt. The hash identifies report bytes; it does not authenticate a
collector or verify remediation.

For the default local tenant, `--open` starts the loopback server and opens the
verified scan's graph after its receipt is written. Ctrl+C stops the server.
Without `--open`, start the printed server command before opening either link.
Non-default tenants must omit `--open`; it rejects that combination before scanning.
On a loopback
bind the server mints a new dev API key on every start and the browser signs in
automatically; for the default tenant the printed `AGENT_BOM_NO_AUTH_ROLE=analyst`
gives that key and browser session the analyst role. A non-default
`AGENT_BOM_TENANT_ID` requires a matching authenticated API-key/OIDC principal;
anonymous access and a static `--api-key` read the default tenant. The command
does not create credentials or change authentication settings. Published
wheels include the dashboard; source checkouts need `make build-ui`.

After changing the project, repeat the command with a new evidence directory.
Both reports and graph snapshots remain available for review. A reduced finding
count or missing graph node alone does not prove a fix.

## 2. Inspect the Bundled Sample Project

For a single-command sample scan with a persisted graph:

```bash
agent-bom quickstart --run --offline --open
```

`--open` starts the local server on the databases the quickstart just verified
and opens the scan's security graph in your browser once the server listens
(Ctrl+C stops it). Without `--open`, the quickstart prints the one command that
starts the server and the graph URL to open.

When the scan persists its graph but its outcome is partial, most often because
the local vulnerability DB is older than `AGENT_BOM_DB_STALE_DAYS` (default 14),
the quickstart still finishes: it warns that coverage is incomplete, prints the
DB age with the `agent-bom db update` refresh command, prints the graph command
and URL (or opens it with `--open`), and exits **1**. Any other non-zero scan
exit stops onboarding before the handoff.

The server needs the `[ui]` extra. When it is not installed in the CLI's
environment, the printed command runs through
`uvx --from 'agent-bom[ui]==<version>' agent-bom serve …` so no separate install
step is needed; `pip install 'agent-bom[ui]'` remains the alternative. Published
wheels include the dashboard assets; source checkouts also need `make build-ui`.

The final handoff prints the absolute JSON report path, the database-backed
control-plane command, and a graph URL pinned to the snapshot just read back.
Start that command before opening the URL. A missing or incomplete persisted
graph fails the quickstart instead of printing a successful handoff.

Set `AGENT_BOM_STATE_DIR` to keep the quickstart's databases and other local
state in a dedicated directory. The printed server command preserves that
directory, including paths containing spaces. Explicit `AGENT_BOM_DB` and
`AGENT_BOM_GRAPH_DB` paths take precedence and are preserved in the handoff.
`quickstart --dry-run` prints the same database configuration without creating
stores.

Credential-reach findings from the scan appear as graph finding nodes linked to
their owning agents. Agent scope summaries include their recorded severity;
Find a path shows the recorded agent/server/credential chain and its final
modeled assessment link. These paths do not establish successful credential use
or effective permission. Run a new scan to populate these nodes in a new
snapshot; historical snapshots are preserved. Path derivation follows at most
six topology hops in the owning agent's tool chain. Sharing a server or
credential does not confer access to a peer's credentials. Each derivation
examines at most 5,000 eligible edges per agent and 100,000 across the snapshot,
and returns at most 10,000 credential paths. Budget exhaustion is recorded in
graph analysis status; partial results are not a clean verdict.

This is sample evidence, not an assessment of your environment. Offline
quickstart inventories the sample and skips package-CVE lookup; zero CVEs is
not a clean verdict. Use `agent-bom scan --demo --offline` for bundled advisory
proof, or omit `--offline` to request live lookup. In the resulting JSON, review
`scan_run` and `coverage_warnings` before interpreting counts. Then scan your
own repository from its root:

```bash
agent-bom scan . -f json -o agent-bom-report.json
```


Keep the resolved lockfile with the repository. npm/Yarn aliases use the registry
package name for advisory lookup; Bun text `bun.lock` files supply exact versions
and dependency paths. Binary `bun.lockb` files and unreadable lockfiles leave
coverage incomplete; convert binary locks with `bun install --save-text-lockfile
--frozen-lockfile --lockfile-only` and rescan. Review `coverage_warnings` before
interpreting a low finding count.

Ruby `Gemfile.lock` platform variants retain their platform provenance while
sharing the gem release version for advisory lookup. For a direct check, use
`agent-bom check nokogiri@1.19.0 -e rubygems`, with the gem version rather than a
platform-specific artifact filename. Invalid gem versions report incomplete
lookup coverage. Graph exports distinguish package versions so each advisory
remains attached to the version that produced it.


From any directory after installing `agent-bom`:

```bash
agent-bom samples first-run
cd agent-bom-first-run
agent-bom scan --inventory inventory.json -p . --enrich
```

From a repository checkout, you can also scan the checked-in fixture directly:

```bash
agent-bom scan \
  --inventory examples/first-run-ai-stack/inventory.json \
  --project examples/first-run-ai-stack \
  --enrich
```

This path shows how real inputs fit together with advisory-backed first-run
fixture dependencies:

- `inventory.json` models agents, MCP servers, credential env var names, and
  tools, including package evidence for vulnerable demo versions.
- The checked-in fixture intentionally avoids installable vulnerable
  `requirements.txt`, `package.json`, and lockfile manifests so repository
  dependency-review gates do not treat demo dependencies as application
  dependencies.
- `agent-bom samples first-run` writes the full generated sample, including
  Python and npm manifests, when a local walkthrough needs project-manifest
  scanning.
- `prompts/agent-system-prompt.md` is available for instruction and prompt
  scanning workflows.

## 3. Open the Dashboard

```bash
uvx --from 'agent-bom[ui]' agent-bom serve --persist ~/.agent-bom/control-plane.db
# or, with the [ui] extra installed:
agent-bom serve --persist ~/.agent-bom/control-plane.db
```

`serve` (and its alias `up`) prints `Open: http://127.0.0.1:8422/`; on a loopback
bind the browser signs in automatically. The per-start dev API key, needed only
for CLI/API calls, is printed on an interactive terminal only and never written
to logs, `--log-json` output or files. Run without the extra and it prints the
exact `uvx` command that works.

That SQLite path keeps scan history, findings, compliance posture, and graph
inventory available after the local process restarts. A bare `agent-bom serve`
remains available for an intentionally ephemeral session.

API keys minted through `POST /v1/auth/keys` or `POST /v1/auth/invitations`
are stored in the same SQLite file (only the scrypt hash and salt are kept), so
they keep authenticating after a restart or upgrade. Without `--persist`,
`AGENT_BOM_DB` or `AGENT_BOM_POSTGRES_URL` the keys live in process memory
only: the mint response then carries `"durable": false` and a `warning`, and
the key stops working when the API restarts. Keys configured through
`AGENT_BOM_API_KEYS` or `--api-key` do not expire; rotate them by changing the
configuration, and a key removed from the configuration stops working at the
next start.

Standalone Skills scans also use this SQLite file (or `AGENT_BOM_DB` when
starting the API directly). The latest result is isolated by authenticated tenant
and survives a process restart. Workers must share the same local database file;
separate pod volumes are separate stores. Without configured persistence, Skills
results are process-local and disappear on restart or differ between workers.

Skills results currently have no automatic age or row-count retention policy.
The latest-result view does not delete earlier runs. Monitor the SQLite file's
size and back it up according to your evidence retention policy; this store is
separate from common scan-job retention and graph inventory.

Postgres and Snowflake do not currently implement Skills result persistence.
When either tier is selected without an explicit SQLite `AGENT_BOM_DB` companion,
the Skills endpoints return `503` before scanning instead of silently losing
results in memory. Other control-plane endpoints keep their configured backend.
An explicitly injected Skills store remains authoritative.

For the curated dashboard demo:

```bash
scripts/demo/load-dashboard-demo.sh http://127.0.0.1:8422
```

Or bootstrap a labeled estate on first API start:

```bash
agent-bom api --demo-estate --allow-insecure-no-auth
```

See [`TRUST.md`](TRUST.md) for what runs in your boundary and how demo data is
labeled in the UI.

For the sample project, export JSON and push it through your normal API import
flow:

```bash
agent-bom scan \
  --inventory agent-bom-first-run/inventory.json \
  --project agent-bom-first-run \
  -f json \
  -o /tmp/agent-bom-first-run.json
```

To retain separate projects in a shared control plane, set
`AGENT_BOM_PUSH_API_KEY` through your secret manager and run:

```bash
agent-bom scan ./my-project --push-url https://control-plane.example/v1/results/push
```

The pushed report includes an opaque, versioned `target_scope` derived from
explicit scan targets before redaction. A complete rescan replaces findings
only for that tenant, source and target; a partial scan retains earlier evidence.
`source_id` identifies the producer, not the entire replacement scope.

Older clients, manually imported reports without a target scope, and collectors
whose account or cluster cannot be identified from explicit targets remain
accepted as independent evidence. Their ingestion receipt reports an unscoped
replacement status and the stored report includes a warning; they cannot clear
earlier scans. These observations can therefore
retain findings that a later scan no longer observes. Use a scoped producer to
establish replacement evidence; do not infer remediation from an unscoped push.

The control plane redacts report metadata before persistence and rebuilds
finding and package totals from the supplied evidence rows. Producer-provided
posture grades are discarded; `/v1/posture` reports that a scorecard is unavailable
when none was computed on the server. A summary-only scoped report is partial,
so it cannot clear earlier findings. These counts describe submitted evidence,
not independent verification of a collector's claims.

Every new push must append a tenant-scoped `results.push.accepted` audit event
before writing evidence; an unavailable audit sink rejects the push with 503.
The event records the authenticated actor, job, source, target-scope identifier
and request fingerprint. It records admission, not commit: follow its job ID to
verify persistence. Failed writes retain the attempt, and successful idempotent
replays do not append another event. Audit and evidence stores are separate
transactions; the audit chain does not protect against an operator who controls
both the records and their signing/checkpoint material.

## 4. Move To Your Own Repo

After the sample makes sense, scan your own project:

```bash
agent-bom scan .
```

Add `--inventory <file>` when you already have agent/server inventory from a
fleet collector, SIEM export, or manually curated source of truth. Add
`--no-discover` when that file is the complete evidence boundary and you do not
want project, cwd, skill, model, dataset, or secret auto-discovery merged into
the result.

## 5. Gate CI on the result

Severity gating defaults to `high`, the same as the GitHub Action: a plain scan
with a high or critical vulnerability exits `1` after writing its report. Known-malicious packages,
suspected ones (typosquat / dependency confusion) and incomplete scans also fail closed with
no flag set.

Adjust the severity threshold or choose an explicit reporting-only scan:

```bash
agent-bom scan . --fail-on-severity high -f sarif -o findings.sarif
agent-bom scan . --fail-on-kev            # any CISA KEV finding fails the build
agent-bom scan . --fail-on-malicious      # any known-malicious package fails the build
agent-bom scan . --warn-on medium --fail-on-severity critical   # two-tier gate
agent-bom scan . --exit-zero --warn-on medium  # vulnerability report only; incomplete/malicious still fail
```

Gate on production dependencies only with `--exclude-dev` (alias `--prod-only`).
It drops packages a lockfile marks as development-only before matching, so the
gate, SARIF, SBOMs and the report all cover the same production scope, and the
report records the exclusion as a scan note. Packages with an unknown scope are
kept. Console tables label dev-only packages `dev` when the flag is not set.

`--warn-on` reports findings below the active failure threshold. Pair it with
`--exit-zero` when all vulnerability severities should be reporting-only;
malicious packages, policy failures, and incomplete scans still return
non-zero. `--preset ci` bundles quiet output, JSON, and fail-on-critical.

In GitHub Actions the composite action propagates the same code plus parsed
counts:

```yaml
- uses: koda-ai-studio/agent-bom@v0
  with:
    format: sarif
    severity-threshold: high
    warn-on-severity: medium
```

The action ref pins the scanner too: a release ref `vX.Y.Z` installs
`agent-bom==X.Y.Z` unless you set `agent-bom-version` (use `latest` for the
newest PyPI release).

The full exit-code and HTTP-status contract — including which codes are stable,
which are reserved, and how the action's outputs map to them — lives in
[`site-docs/reference/exit-codes.md`](../site-docs/reference/exit-codes.md).

### Filesystem scope and completion

Run `agent-bom secrets . --offline --format json` to inspect supported source and configuration files. The report separates `exclusions` (Git metadata, scanner-policy directories, repository ignores and duplicate worktrees) from incomplete-coverage `warnings`. A complete result describes the configured scope; it does not claim excluded contents were inspected. An explicitly requested excluded directory can be scanned as the root.

A CI scan analyses every eligible file by default: a CI environment variable, non-terminal output, a `--fail-on-*` gate or a machine format such as SARIF turns off the interactive source budget. `--quick` opts a job into the budget (500 code-analysis files, 1,000 secret-scan and AI-component files); its result is marked incomplete, so an otherwise clean scan exits non-zero.

Repository scan reports retain the same scope receipts as non-failing scan issues. Read failures, directory symlinks and exhausted file budgets still produce incomplete coverage. Review those receipts before treating a scan as evidence, then narrow or correct the target and rescan.

### Follow a finding through exported evidence

```bash
agent-bom scan . -f sarif -o findings.sarif
agent-bom scan . -f cyclonedx -o inventory.cdx.json
agent-bom scan --sbom inventory.cdx.json --no-scan -f json -o imported.json
```

SARIF uses the recorded dependency file, including its repository-relative
subdirectory. A package without source-file evidence has a logical package
location; it does not point to a guessed manifest or line.

CycloneDX imports retain declared dependency edges, component hashes, and
agent/server inventory membership from agent-bom exports. Imported edges are
declarations, not proof of runtime reachability. Imported findings remain
visible with `--no-scan`; this does not refresh their advisory assessment.
Inspect `scan_run` before using the result as a gate: missing or incomplete
composition evidence stays partial. With `--no-scan`, completion describes
the requested import, not a fresh vulnerability assessment. Run again without `--no-scan` to refresh
advisory matches, or rescan the original target to refresh inventory coverage.

## Choose the next workflow

A console scan in an interactive terminal ends with next steps chosen from
what it found (a CI gate when there are findings; the MCP server, `agent-bom watch`
and the install guard when agents are present) and, once per machine, a GitHub
star tip. Rescanning the same target prints a one-line `Since last scan` delta:
new and resolved vulnerabilities and new MCP servers or tools, computed with the
same comparison as `agent-bom report diff`. Neither appears in JSON, SARIF,
CycloneDX, SPDX, quiet mode or CI, and neither changes the exit code. Set
`AGENT_BOM_NO_HINTS=1` to hide the tips and `AGENT_BOM_NO_SCAN_MEMORY=1` to stop
remembering scans ([what is stored](PERMISSIONS.md#what-we-never-do)).

| Task | Artifact and next step |
|---|---|
| Scan a repository or gate CI | Export SARIF or an SBOM, then inspect findings and re-scan the same scope. See [CLI reference](cli.md). |
| Answer "am I affected by CVE-X?" | Refresh the advisory data, match the CVE against stored scans, then patch and rescan. See [Respond to a new CVE](RESPOND_TO_A_NEW_CVE.md). |
| Explain a finding to your team | Save scan JSON, then run `agent-bom report impact scan.json -o impact-brief.html`. Review the [impact brief](operations/IMPACT_BRIEF.md) and its source receipts before sharing. |
| Share inventory and evidence | Start the [self-hosted control plane](DEPLOY_PLATFORM.md), then connect a scoped source. |
| Review cloud posture | Create a [provider grant](CLOUD_CONNECT.md), inspect collection coverage, then investigate supported findings. |
| Use a coding assistant | Configure an [MCP client](MCP_SERVER.md), choose a task profile, then query the returned evidence. |

## Pre-commit hook

**Use case**: Block secrets, PII, and vulnerable dependencies before they are
committed, on the developer's machine.

agent-bom publishes consumer-facing hooks in `.pre-commit-hooks.yaml`. Add them
to your repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/koda-ai-studio/agent-bom
    rev: v0.116.0
    hooks:
      - id: agent-bom-secrets
      - id: agent-bom-scan
```

Then enable the hooks:

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files   # optional: run immediately
```

Available hook ids:

| Hook id | Command | Purpose |
| --- | --- | --- |
| `agent-bom-secrets` | `agent-bom secrets .` | Scan the working tree for hardcoded secrets and PII. |
| `agent-bom-scan` | `agent-bom scan --fail-on-severity high` | Scan dependencies, agents, and MCP servers; fail on high-or-above findings. |

pre-commit installs the `agent-bom` package itself into an isolated environment,
so no separate install step is required for the hooks.

## Baseline diffing in CI

**Problem**: Every run re-reports the same pre-existing findings, so CI stays red
**Solution**: Diff the report against a saved baseline and gate on new findings only

```bash
# Save a scan report to use as the baseline
agent-bom agents --output /var/lib/agent-bom/baseline.json

# Later runs: diff against it and report only what is new
agent-bom agents --baseline /var/lib/agent-bom/baseline.json \
               --delta \
               --output /var/lib/agent-bom/delta.json
```

`--delta` bases the exit code on new findings only — pre-existing ones are
suppressed — so a CI gate surfaces exactly what the current change introduced.
`--save` writes a run to `~/.agent-bom/history/` if you want a diffable trail
without managing baseline paths yourself.

**This does not reduce scan work.** There is no incremental scan mode: every
run performs a full inventory of the configured scope. `--baseline` and
`--delta` are post-scan report filters, so they cut review noise and CI
failures, not scan time or cost.

## GitLab and Jenkins artifacts

A GitLab job can retain a CycloneDX artifact even when the finding gate fails:

```yaml
ai-bom-scan:
  image: python:3.13-slim
  script:
    - pip install agent-bom
    - agent-bom scan . -f cyclonedx -o ai-bom.json --fail-on-severity high
  artifacts:
    when: always
    reports:
      cyclonedx: ai-bom.json
    paths:
      - ai-bom.json
    expire_in: 30 days
```

In Jenkins, use the scanner's verdict and retain its JSON evidence:

```groovy
pipeline {
    agent any
    stages {
        stage('Scan') {
            steps {
                sh 'pip install agent-bom'
                sh 'agent-bom scan . -f json -o scan.json --fail-on-severity high'
            }
        }
    }
    post { always { archiveArtifacts artifacts: 'scan.json', allowEmptyArchive: true } }
}
```

Inspect the saved artifact and collection coverage before assigning remediation.
An infrastructure failure or missing artifact is not a clean security verdict.
