<p align="center">
  <a href="https://koda-ai-studio.github.io/agent-bom/demo/"><img src="docs/images/social-preview.svg" alt="agent-bom — AI supply-chain BOM: supported agents, MCP servers and AI packages, and what each one can reach." width="1280" /></a>
</p>

<p align="center">
  <a href="https://github.com/koda-ai-studio/agent-bom/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/koda-ai-studio/agent-bom/ci.yml?branch=main&style=flat&label=Build&logo=github" alt="Build"></a>
  <a href="https://pypi.org/project/agent-bom/"><img src="https://img.shields.io/pypi/v/agent-bom?style=flat&label=PyPI&logo=pypi&logoColor=white&cacheSeconds=60" alt="PyPI"></a>
  <a href="https://pypi.org/project/agent-bom/"><img src="https://img.shields.io/badge/Python-3.11%E2%80%933.14-blue?style=flat&logo=python&logoColor=white" alt="Python 3.11 through 3.14"></a>
</p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue?style=flat" alt="Apache-2.0 license"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/koda-ai-studio/agent-bom"><img src="https://img.shields.io/ossf-scorecard/github.com/koda-ai-studio/agent-bom?style=flat&label=OpenSSF%20scorecard" alt="OpenSSF Scorecard"></a>
</p>
<!-- mcp-name: io.github.koda-ai-studio/agent-bom -->

<p align="center"><b>AI supply-chain BOM: <a href="#what-it-covers">supported</a> agents, MCP servers and AI packages, and what each one can reach.</b></p>

For AppSec, platform and AI teams who run Claude Code, Cursor, Codex or any MCP
client. Follow **agent → MCP server → tool** and see which
packages and credential references appear on the same server. Use those
connections to decide which findings to investigate first.
Local scans need no account. Teams can self-host the dashboard.

- **Ranked by reach.** OSV, GitHub advisories and NVD, with KEV and EPSS, weighted by what the affected agent can reach.
- **Check the evidence.** Distinguish configured access from recorded activity. Review coverage gaps before treating a scan as clean. Credential references show names only.
- **Free to run.** Apache-2.0 CLI, GitHub Action and MCP server; Docker Compose or Helm for your team.

<p align="center"><a href="#quick-start"><b>Quick start</b></a> · <a href="site-docs/getting-started/start-by-role.md"><b>Start by role</b></a> · <a href="https://koda-ai-studio.github.io/agent-bom/demo/"><b>Try in browser</b></a> · <a href="#from-laptop-to-team-to-org">Laptop → team → org</a> · <a href="docs/HOW_IT_WORKS.md">How it works</a> · <a href="docs/GALLERY.md">Product tour</a> · <a href="https://koda-ai-studio.github.io/agent-bom/mcp-servers/">MCP server risk catalog</a> · <a href="https://koda-ai-studio.github.io/agent-bom/">Docs</a></p>

## Quick start

**[Trace access in the browser](https://koda-ai-studio.github.io/agent-bom/demo/security-graph?lens=access).**
Follow a simulated service account through a role to Developer Copilot.
Choose **Defend** to review a change or **Compare configurations** to see
which agents share a server. The sample is read-only.

**Scan this machine.** With [uv installed](https://docs.astral.sh/uv/getting-started/installation/):

```bash
uvx agent-bom scan -f html -o agent-bom-report.html
```

It finds the agents you use (Claude Desktop and Claude Code, Cursor, Codex and
others), the MCP servers each one runs, and the packages, tools and credential
variables behind them, then ranks findings by that reach.
Open `agent-bom-report.html` for inventory, findings and fix guidance; run it
again later to see what changed.

**Open the dashboard.** Scan a bundled sample, start the local server and open
its graph in one step (Ctrl+C stops the server):

```bash
uvx --from 'agent-bom[ui]==0.116.0' agent-bom quickstart --run --open
```

In **Explore connections**, follow **Cursor First-Run Workspace** to
`browser-helper`. It provides `fetch_page_title` and references
`BROWSER_SESSION_TOKEN`. Open the finding to review the configured access
and the proposed fix.

**Try your own project.** Stop the sample server. From your repository root,
replace `quickstart --run --open` above with `quickstart --project . --run --open`.
This reads project files, queries advisory services and saves a private report,
graph and `activation.json`. [Review coverage and compare a rescan](docs/FIRST_RUN.md#activate-your-own-project-in-the-dashboard).

**How decisions are made.** The [scanner and graph](docs/ARCHITECTURE.md)
turn inventory and recorded relationships into findings and policy decisions
without a model. [Optional AI enrichment](docs/AI_ENRICHMENT.md) adds advisory
explanations with model provenance and prompt and response hashes.
Review the underlying evidence before changing access.

**Separate reference lab** · How could a public service reach customer records?

<p align="center"><a href="docs/images/agent-exposure-path-dark-live.png"><picture><source media="(prefers-color-scheme: light)" srcset="docs/images/agent-exposure-path-light-live.png"><img src="docs/images/agent-exposure-path-dark-live.png" alt="Reference lab exposure path: from the Internet, the public reference-evidence-api Kubernetes service fronts a container whose image carries CVE-2023-4863; the reference workload agent runs on it and authenticates as its service account, which is granted access to modeled customer records; the agent also uses the document-review MCP server, which provides render_untrusted_image" width="1100"></picture></a></p>

*Reference lab: recorded configuration, an SBOM advisory match and modeled permissions, not an exploit.* [What the graph shows](docs/GALLERY.md#what-the-readme-graph-shows)

<p align="center"><img src="docs/images/demo-latest.gif" alt="Recorded agent-bom CLI showing sample findings and remediation guidance; no fix executed" width="920" /></p>

<details>
<summary>Scan a repository, try the demo, gate pull requests, exit codes</summary>

Scan a repository instead, from its root. No MCP configuration in the project?
Package findings still apply.

```bash
uvx agent-bom scan . -f html -o agent-bom-report.html
```

Gate pull requests with one line in a workflow:
`uses: koda-ai-studio/agent-bom@v0` ([GitHub Action](site-docs/integrations/github-action.md)).

No agents configured yet? `uvx agent-bom scan --demo --offline` scans a bundled sample.
Exit `1` is expected because the sample trips the security gate. On your own
project, exit `1` can mean a security gate or incomplete assessment. Always
inspect the report and coverage ([exit codes](site-docs/reference/exit-codes.md),
[first-run guide](docs/FIRST_RUN.md)).

Add `--offline` to the dashboard quickstart to stay off the network. Offline
quickstart skips package-CVE lookup, so zero CVEs is not a clean verdict; use
the bundled demo for advisory-backed findings or
[populate the advisory database](docs/FIRST_RUN.md). No install at all?
[Try the demo in your browser](https://koda-ai-studio.github.io/agent-bom/demo/)
on labelled sample data.

</details>

<details>
<summary>What each scan reads and what it does not establish</summary>

The sample path shows a configured credential reference. It does not prove
the tool ran or used the credential.

`uvx agent-bom scan` reads the agent configuration files in known client
locations on this machine; `uvx agent-bom scan --dry-run` lists every file and
lookup it would make without reading anything.
`uvx agent-bom scan .` stays inside the repository: packages, MCP configuration,
secrets and personal data, skills and IaC. Both run locally and send the project
no data; package names and versions are checked against public advisory
databases unless you scan `--offline`. Missing evidence is reported as partial,
not clean. See
[what a scan does and does not establish](docs/FIRST_RUN.md#what-this-scan-does-and-does-not-establish).

</details>

## Screenshots

<table>
<tr>
<td width="50%" valign="top"><b>Overview</b><br>Posture, open issues by severity and coverage for one snapshot.<br><a href="docs/images/dashboard-light-live.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-live.png"><img src="docs/images/dashboard-light-live.png" alt="Sample data: Overview with risk posture grade, open issues by severity and findings by security area" width="450"></picture></a></td>
<td width="50%" valign="top"><b>Findings tied to agents</b><br>Each CVE with its package, the agent it affects, CVSS and the fix version.<br><a href="docs/images/findings-queue-live.png"><img src="docs/images/findings-queue-live.png" alt="Sample data: findings queue listing CVEs with priority, affected package and agent, CVSS and the upgrade that fixes each" width="450"></a></td>
</tr>
<tr>
<td valign="top"><b>Attack path</b><br>From a contractor identity through a role and an agent to a critical CVE, with hop receipts.<br><a href="docs/images/security-graph-light-live.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/security-graph-live.png"><img src="docs/images/security-graph-light-live.png" alt="Sample data: attack path from a contractor user through a service account, admin role, Developer Copilot agent and workload to next@15.2.2 and CVE-2025-29927" width="450"></picture></a></td>
<td valign="top"><b>Agent architecture</b><br>Multi-agent harnesses declared in source, and which agents carry findings.<br><a href="docs/images/agent-architecture-flow-light-live.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/agent-architecture-layered-dark-live.png"><img src="docs/images/agent-architecture-flow-light-live.png" alt="Sample data: LangGraph supervisor harness drawn as a flow from entry to finish, with conditional routes, handoffs and a finding badge on the supervisor" width="450"></picture></a></td>
</tr>
<tr>
<td valign="top"><b>Remediation plan</b><br>Package upgrades ordered by reach, severity and available fix.<br><a href="docs/images/remediation-light-live.png"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/remediation-live.png"><img src="docs/images/remediation-light-live.png" alt="Sample data: package remediation plan listing next and urllib3 upgrades with CVE, severity, fix version, impact and the agents and credentials they reach" width="450"></picture></a></td>
<td valign="top"><b>Inventory</b><br>Packages, MCP servers, agents, identities, images and cloud resources in one list.<br><a href="docs/images/inventory-live.png"><img src="docs/images/inventory-live.png" alt="Sample data: asset inventory with counts of packages, MCP servers, AI agents, cloud resources, identities and container images, and a filterable asset table" width="450"></a></td>
</tr>
</table>

*Sample data.* [More screenshots](docs/GALLERY.md)

## From laptop to team to org

- **On your laptop:** `uvx agent-bom scan .` for findings with fixes and a delta
  on every rescan; `claude mcp add agent-bom -- uvx agent-bom mcp server` to use
  agent-bom as a tool inside your coding agent ([MCP server](docs/MCP_SERVER.md), [plugins](#integrations)).
- **In your team:** `uses: koda-ai-studio/agent-bom@v0` on pull requests and a
  weekly `schedule:` for a PR gate with a findings comment, SARIF in code
  scanning and a weekly rescan that catches new CVEs in unchanged code
  ([GitHub Action](site-docs/integrations/github-action.md)).
- **Across your org:** `agent-bom up` locally, then Docker Compose or the Helm
  chart from `oci://ghcr.io/koda-ai-studio/charts/agent-bom` for retained scans,
  one graph of agents, MCP servers, packages and credentials, SSO and audit in
  your own infrastructure ([self-host](#self-host-in-your-environment)).

All three are free under Apache-2.0 and are adoption paths, not editions. There
is no managed cloud offering today; community support runs on GitHub
([deployment chooser](site-docs/deployment/overview.md#choose-your-workflow),
[support model](docs/ENTERPRISE_SUPPORT_MODEL.md)).

## What it covers

Agents and MCP servers, models and AI platforms, dependencies, code, containers
and IaC, cloud and data platforms, and a runtime MCP proxy and gateway. Exports
are SARIF, CycloneDX, SPDX, JSON and HTML.

[Choose a workflow](docs/ARCHITECTURE.md#system-overview) for discovery,
application security, vulnerability management, graph investigation, runtime
enforcement or incident response. The guide shows which evidence each step
needs and what to verify before acting.

<details>
<summary>Coverage by area</summary>

| Area | What you get |
|---|---|
| AI agents and MCP | Agents, MCP servers, tools and credentials from local configs and agent frameworks, linked to what they can reach. |
| Models and AI platforms | Supported OpenAI, Hugging Face, Ollama, MLflow and W&B assets, with available model provenance beside dependencies and agent context. |
| Runtime | An MCP proxy and gateway that alert on poisoned tools and injected results, or block them with `--injection-mode enforce`. |
| SBOM, AI-BOM and Agent-BOM | Software SBOMs in CycloneDX or SPDX. CycloneDX AI components carry collected model metadata. Native agent-bom JSON connects agents, MCP servers, tools, credential references and packages. |
| Dependencies | Lockfiles and manifests across Python, JavaScript, Go, Java, .NET, Rust and more, matched against OSV, GitHub advisories and NVD with KEV and EPSS. |
| Code | Findings imported from any SARIF producer, plus native analysis of AI code (prompt-injection sinks, guardrails, tool exposure) and whether your code reaches the vulnerable function. |
| Containers and IaC | Images scanned in bounded memory and time; Dockerfile, Terraform, Kubernetes, Helm and compose risks with exact lines in SARIF. |
| Cloud and data platforms | Read-only collection from AWS, Azure, GCP, Kubernetes, Databricks and Snowflake, with provider-specific posture checks and graph context. Per-lane rule counts are generated from code in the [capability matrix](docs/VENDOR_COVERAGE.md#capability-matrix). |
| GPU and AI infrastructure | AI workloads on CoreWeave, Nebius, Lambda, RunPod, Vast.ai and Crusoe; GPU containers and Kubernetes GPU nodes. Collection depth varies by provider. |

Findings map to
[OWASP LLM Top 10, OWASP Agentic Top 10, OWASP MCP Top 10, MITRE ATLAS, EU AI Act and NIST AI RMF](site-docs/features/compliance.md).

Generate a BOM from a project, or inspect an agent inventory with sample data:

```bash
agent-bom scan --project . -f cyclonedx -o sbom.cdx.json
agent-bom scan --project . -f spdx -o sbom.spdx.json
agent-bom scan --demo --offline -f json -o agent-bom.json
```

Model metadata appears when the source supplies it.

</details>

<details>
<summary>All supported sources and evidence destinations, by category</summary>

<!-- integrations:begin (generated by scripts/render_social_preview_svg.py; do not edit) -->
| Area | Integrations |
|---|---|
| AI clients + IDEs | Claude, Codex, Cursor, GitHub Copilot, Windsurf, Cortex Code, Gemini CLI, JetBrains AI, Junie, Amazon Q, Cline, Roo Code, Continue, Zed, Goose, Snowflake CLI, Docker MCP Toolkit, Tabnine, Sourcegraph Cody, Aider, Void, Aide, Trae, Pieces, OpenClaw, mcp-cli |
| AI platforms + model hubs | OpenAI, Hugging Face, Ollama, MLflow, W&B, Langfuse, LangSmith |
| GPU + neo clouds | CoreWeave, Nebius, Lambda, RunPod, Vast.ai, Crusoe, GPU containers + K8s GPU nodes |
| Hyperscalers + Kubernetes | AWS, Azure, GCP, Kubernetes |
| Data + vector stores | Snowflake, Databricks, Supabase, Pinecone, Qdrant, Weaviate, Chroma, Milvus |
| Identity + SaaS + dev | Okta, GitHub Actions, Vercel, Microsoft Entra ID, Jira, ServiceNow, Slack, Jamf |
| Evidence out | ClickHouse, BigQuery, S3, GCS, Azure Blob, Jira tickets, Slack alerts, Vanta, Drata, OCSF syslog |

Product names and logos are trademarks of their owners, used only to identify supported evidence sources. Their use does not imply endorsement or partnership.
<!-- integrations:end -->

</details>

## Investigate context and exposure

Select an agent such as Document Intake Agent, open CVE-2023-4863 (high,
KEV-listed) and follow each arrow back to its source evidence. Take the proposed
[remediation](docs/GALLERY.md#engineers-and-grc-fix-and-verify), then
[rescan the changed pin](examples/connected-bom/README.md) and compare
snapshots; the comparison verifies the changed input, not a running deployment.

<details>
<summary>Am I affected by a new CVE?</summary>

Match it against stored scans, including CVEs only NVD has published. You get
affected assets with their patch target, possibly affected distro packages to
verify, and the blast radius ([walkthrough](docs/RESPOND_TO_A_NEW_CVE.md)):

```bash
agent-bom db update                                   # refresh OSV, NVD, KEV and EPSS
agent-bom db advisory affected CVE-2026-109618        # most recent saved scan
agent-bom db advisory affected CVE-2026-109618 --report <scan-report.json> --format json   # a JSON report written by an earlier scan
```

Against a running control plane, one answer covers every retained scan, for an
advisory or a package, with the exposure window, fix state and what the affected
hosts reach: `agent-bom findings affected CVE-2026-109618` (or `pillow@9.0.0`),
`GET /v1/affected?q=...`, or the MCP tool `am_i_affected`. List what you can fix
now with `agent-bom findings list --fix available`.

From an MCP client, the read-only `affected_assets` tool (`graph` and `full`
profiles) takes the same `advisory_id`. In CI, run `uvx agent-bom db update`
before the GitHub Action step (its `auto-update-db` default only refreshes
feeds that missed the daily freshness target). To explain a finding to your team,
[create an impact brief](docs/operations/IMPACT_BRIEF.md).

</details>

<details>
<summary>One package across three inputs: a sample correlation graph</summary>

**One package, three parsed inputs.** A repository pin, an image SBOM and a
modeled Kubernetes workload resolve to one `pillow@9.0.0`.

<p align="center"><a href="docs/images/graph-relationship-dark-live.png"><picture><source media="(prefers-color-scheme: light)" srcset="docs/images/graph-relationship-light-live.png"><img src="docs/images/graph-relationship-dark-live.png" alt="Repository pin, image inventory and Kubernetes deployment occurrence resolving to one pillow package linked to KEV-listed CVE-2023-4863, with the plain-language relationship evidence open" width="1100"></picture></a></p>

*Sample data.* [Repository and cloud graphs](docs/GALLERY.md#context-correlation-and-reachability) · [Run the reference lab](examples/reference-evidence-lab/README.md) · [Reproduce these screenshots](docs/GALLERY.md#reproduce-the-readme-screenshots)

</details>

## Self-host in your environment

Your infrastructure, identity, database and audit boundary. Start a local pilot
from a [published release checkout](https://github.com/koda-ai-studio/agent-bom/releases):

```bash
git clone --depth 1 --branch v0.116.0 https://github.com/koda-ai-studio/agent-bom.git && cd agent-bom
AGENT_BOM_IMAGE_TAG=0.116.0 docker compose up -d
```

Open **http://localhost:3000**, then **Connections** or **New Scan**. The pilot
binds to loopback and retains state in a Docker volume. Before sharing access,
move to the [authenticated deployment](site-docs/deployment/authenticated-hosted-instance.md).

<details>
<summary>Deployment options (5): CLI, local dashboard, Compose pilot, authenticated host, Helm</summary>

| Deployment | First step | Result and next step |
|---|---|---|
| CLI or CI job | `agent-bom scan --demo --offline -o report.json` | Labelled sample findings in JSON; scan your own inventory or configure a [CI gate](docs/FIRST_RUN.md#pre-commit-hook). |
| Local API and dashboard | `agent-bom quickstart --run --open` | Sample report and persisted graph; starts the loopback server and opens the graph. |
| Docker Compose pilot | Release checkout and `docker compose up -d` above | Loopback API/UI with retained state; connect a read-only source and run a scan. |
| Authenticated single host | [Platform Compose setup](site-docs/deployment/authenticated-hosted-instance.md) | Login-gated API/UI and PostgreSQL; configure TLS, identity, secrets and backups before sharing access. |
| Kubernetes / EKS | [Helm deployment](site-docs/deployment/control-plane-helm.md) | Control plane in your cluster; provision role-separated secrets and storage, then validate authentication and health. |

For cloud accounts, add a scoped read-only connection, verify access, then start a scan.

</details>

<details>
<summary>Operating modes (5): scan, fleet inventory, MCP server, runtime proxy, runtime gateway</summary>

Modes can be combined:

| Mode | What it does | Start |
|---|---|---|
| Scan | Collect inventory and findings on demand or in CI; retain reports and graph evidence. | [First run](docs/FIRST_RUN.md) |
| Fleet inventory | Endpoints or collectors sync inventory to the control plane; review last-seen evidence. | [Fleet sync](site-docs/deployment/proxy-vs-gateway-vs-fleet.md#fleet) |
| MCP server | `agent-bom mcp server` exposes security tools to an MCP client. | [Tool profiles](docs/MCP_SERVER.md) |
| Runtime proxy | Wrap selected local stdio MCP servers to inspect tool calls; verify decisions in the audit trail. | [Proxy setup](site-docs/deployment/proxy-vs-gateway-vs-fleet.md#proxy) |
| Runtime gateway | Relay selected remote MCP traffic through a shared service; validate client auth, policy and upstream connectivity. | [Gateway setup](site-docs/deployment/proxy-vs-gateway-vs-fleet.md#gateway) |

</details>

<details>
<summary>Console terms: Sources, Assets, Findings, Issues</summary>

- **Sources** describes recorded evidence: local scans, fleet inventory, cluster
  scans, CI/CD, imported evidence, or mixed sources. It does not select a
  deployment type or enable runtime enforcement. **Demo data** marks labelled
  sample inventory.
- **Assets** are inventoried resources; **Findings** are detections on those
  resources; **Issues** group related findings for investigation or remediation.
- **Affected assets** counts distinct resources only when that count is
  available. One finding may belong to several security areas, so area counts
  must not be summed. Repeated observations across scans are shown separately.

Preview and community deployment paths have separate
[support boundaries](site-docs/deployment/product-boundaries.md).

</details>

[Docker pilot guide](docs/DEPLOY_PLATFORM.md) · [Compose with PostgreSQL](deploy/docker-compose.platform.yml) · [Choose a deployment](site-docs/deployment/overview.md) · [Enterprise controls](docs/TRUST.md) · [Connect cloud accounts](docs/CLOUD_CONNECT.md)

## Integrations

<details>
<summary><b>Claude Code and Codex plugins</b>: ask your coding agent instead of reading a report</summary>

In Claude Code:

```text
/plugin marketplace add koda-ai-studio/agent-bom
/plugin install agent-bom@agent-bom
```

In Codex, run `codex plugin marketplace add koda-ai-studio/agent-bom`, then
install **agent-bom-local** from the Plugins Directory. Both plugins run the
pinned agent-bom release locally and send nothing to an agent-bom service.

| Ask | Skill |
|---|---|
| "Is this project safe to ship?" | `checkup`: one verdict and the three fixes that matter most |
| "Am I affected by CVE-2025-29927?" | `affected`: affected or not found in what was scanned, never "safe" |
| "What have my agents been doing?" | `activity`: MCP usage, unused servers, risky commands from local session history |
| "Are my agent settings too permissive?" | `audit-mcp` and `audit-skills` |
| "Give me an AI-BOM" | `bom`: CycloneDX or SPDX for this machine, a project, an image or a cloud account |

Add `/plugin install agent-bom-guard@agent-bom` to block malicious and
typosquatted package installs before Claude runs them.
[All skills and their permissions](integrations/claude-code/README.md) ·
[Guard details](integrations/agent-bom-guard/README.md)

</details>

<details>
<summary>Work with your existing tools</summary>

Use **CLI or GitHub Action**, **REST API**, or **MCP**; export **SARIF, CycloneDX,
SPDX, JSON and HTML**. Cloud connectors and fleet sync collect inventory;
proxy and gateway deployments add runtime evidence.

For other MCP clients, run `agent-bom mcp server`, or try its tools first in the
[Glama MCP server listing](https://glama.ai/mcp/servers/@koda-ai-studio/agent-bom).
Start with eight focused tools in the default profile.
[Choose an MCP profile](docs/MCP_SERVER.md) for graph, cloud, runtime or audit work.
[Try three investigations](docs/MCP_SERVER.md#investigation-workflows): affected agents, exposure receipts and a before/after scan comparison.
[Import existing scanner reports](docs/IMPORTERS.md) without replacing their source evidence.

Check a dependency before installing it with
`uvx agent-bom check requests@2.33.0 --ecosystem pypi`. Add
[pre-commit and CI setup](docs/FIRST_RUN.md#pre-commit-hook) for repeated checks.

[Proxy, gateway and fleet](site-docs/deployment/proxy-vs-gateway-vs-fleet.md) · [Integration capability matrix](docs/CLOUD_CONNECT.md) · [MCP client setup](docs/MCP_SERVER.md) · [Smithery migration](site-docs/integrations/smithery.md)

</details>

<details>
<summary>Show your scan status in your own README</summary>

The GitHub Action writes a job summary with severity counts, the top findings
and their fixes, and says when a scan was partial. To link your README to your
own workflow, add a standard GitHub workflow badge (replace `OWNER/REPO` and the
workflow file name); the Action's `badge:` input also writes shields.io badge JSON:

```markdown
[![agent-bom](https://github.com/OWNER/REPO/actions/workflows/agent-bom.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/agent-bom.yml)
```

</details>

## Trust and evidence

Discovery uses read-only access by default. Explicit disk side-scans create
temporary cloud resources. Missing evidence stays unavailable or partial;
control mappings are not audit certification.

<details>
<summary>What the graphs and mappings do and do not establish</summary>

- Screenshots use sample and reference-lab data; [what the graph shows](docs/GALLERY.md#what-the-readme-graph-shows)
  covers which links are modeled rather than observed.
- Retained scans correlate by exact, tenant-scoped identities.
- A graph path does not prove exploitation. Credential references are names,
  not secret values.
- Persisted runtime, proxy and gateway activity retains source receipts and
  bounded time windows in the graph. Exact inventory references can bind
  records; unresolved identities and collection gaps remain explicit. Recorded
  activity does not prove execution or grant access. See the
  [runtime evidence boundaries](docs/TRACE_CONNECTIONS.md).
- MITRE technique associations provide investigation context, not proof of an
  attack. [ATLAS mapping receipts](docs/ATLAS_COVERAGE.md) retain the weakness
  association and source catalog hashes.
- A BOM is an inventory, not proof of safe execution or complete collection.

</details>

[How it works](docs/HOW_IT_WORKS.md) · [Measured matcher proof](site-docs/features/scanning.md#reproducible-matching-evidence) · [Product boundaries](docs/PRODUCT_BOUNDARIES.md) · [Permissions](docs/PERMISSIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [Release verification](docs/RELEASE_VERIFICATION.md) · [Graph data model](docs/graph/DATA_MODEL.md)

## How it's built

agent-bom is built by two maintainers working with AI coding agents. Every
change, whoever or whatever wrote it, passes the same gates before it merges:
- tests in the same change;
- signed commits;
- a pull request with the full CI run (unit, browser, secret, dependency and code scanning);
- a 1,000-line limit per file;
- a threat-model note for changes that cross a trust boundary;
- maintainer approval.

A release preflight runs before every tag. To check the performance claims
yourself, run `python scripts/bench/quick_bench.py` (about a minute; see
[How it works](docs/HOW_IT_WORKS.md#measure-it-yourself)).

## Contributing and support

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/koda-ai-studio/agent-bom)

Start with the [first PR guide](CONTRIBUTING.md#your-first-pr-in-30-minutes)
or a [`good first issue`](https://github.com/koda-ai-studio/agent-bom/issues?q=is%3Aopen+label%3A%22good+first+issue%22).
Ask in [GitHub Discussions](https://github.com/koda-ai-studio/agent-bom/discussions) (or [Discord](https://discord.gg/3YmYPqKZh5)), share [feedback](https://github.com/koda-ai-studio/agent-bom/issues/new?template=feedback.yml),
or follow the [maintainer path](GOVERNANCE.md) ([review owners](MAINTAINERS.md)).

[Contributing](CONTRIBUTING.md) · [Capabilities and roadmap](docs/ROADMAP.md) · [Support](SUPPORT.md) · [Report an inaccurate finding](https://github.com/koda-ai-studio/agent-bom/issues/new?template=inaccurate_finding.yml) · [Apache-2.0](LICENSE)

If agent-bom is useful to you, a star on GitHub helps other teams find it.

Source version: **v0.116.0** · Latest release: **v0.116.0** · [Changelog](CHANGELOG.md)
