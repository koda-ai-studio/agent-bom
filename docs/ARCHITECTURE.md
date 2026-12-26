# Architecture

AI supply-chain BOM: supported agents, MCP servers and AI packages, and what each one can reach.

Start with a scan to see which agents, tools and packages are present. Add the
control plane for shared evidence. Route calls through a gateway when you need
runtime policy enforcement. Defender is a view in that control plane. It uses
the same gateway records and fleet controls, with no extra service to deploy.

## System overview

| Workflow | Start with | What it gives you | What to verify next |
|---|---|---|---|
| Discovery and inventory | Local project, authorized cloud connector or fleet sync | Observed assets, sources and ownership where recorded | Check account, region, collection time and gaps in scope. |
| Application security | Scan a repository, image, infrastructure configuration or SBOM | Findings and reports for developers and CI | Match the component, ecosystem and installed version to the affected range. |
| Vulnerability management | Findings and advisory data | Affected versions, available fixes and prioritization signals such as KEV and EPSS | Check advisory freshness and reachability evidence. Rescan the same scope after a fix. |
| Security graph | A persisted scan or connected inventory | Recorded relationships, modeled paths and context for each hop | Inspect source and direction. A grant alone does not establish use. |
| Runtime enforcement | Configure a proxy or gateway and route calls through it | Policy decisions and runtime evidence | Distinguish audit from enforcement. An allowed call can fail upstream. |
| Investigation and response | Runtime → Defender with submitted gateway activity | Session branches, exact fleet matches, administrator-confirmed quarantine and a policy retest | Confirm identity independently. Verify the target denial and control allowance, then check live gateway logs. |

### How the evidence connects

A lockfile can establish that an application includes an affected package.
A deployment record can link that application to a workload. A role binding
can link the workload to a principal at a recorded scope. Check the source
for every link. If an identity is missing, keep the path incomplete.

Gateway decisions supply a separate observation. Correlate the tenant, caller,
source, session and trace before acting. A package finding cannot quarantine
an agent. A policy retest cannot close a package finding.

A standalone scan needs no running dashboard. The Next.js dashboard calls the
REST API. The API checks tenant and permissions before reading the activity
ledger or changing Fleet. Optional AI can order evidence checks. Only an
administrator can request quarantine from Defender.
[Investigate a decision and review rollback](SELF_GOVERNANCE.md#investigate-a-gateway-decision).

### Service boundaries

Arrows are Python imports or calls in the current source, except the dashed
UI arrow, which is HTTPS.

```mermaid
flowchart TB
    subgraph entry["Entry points"]
        CLI["CLI · GitHub Action · Docker<br/>cli/"]
        MCP["MCP server<br/>mcp_server*.py · mcp_tools/"]
        API["REST API<br/>api/ (FastAPI)"]
        GW["Gateway / proxy<br/>gateway_server.py · proxy.py · runtime/"]
    end
    UI["Next.js UI<br/>ui/"]
    SCAN["Scan pipeline<br/>discovery/ · parsers/ · scanners/<br/>cloud/ · iac/ · enrichment.py"]
    GRAPH["Graph builder<br/>graph/ · contract in graph/ports.py"]
    STORES["Stores<br/>SQLite: db/graph_store.py, api/*_store.py<br/>Postgres + row-level security: api/postgres_*.py"]
    OUT["Exports and compliance<br/>output/ (SARIF, CycloneDX, SPDX, HTML, OCSF)<br/>compliance_*.py framework mappings"]
    CORE["core/<br/>tenancy · severity · CVSS · package identity · settings · errors"]

    UI -. HTTPS .-> API
    CLI --> SCAN
    MCP --> SCAN
    API --> SCAN
    CLI --> GRAPH
    MCP --> GRAPH
    API --> GRAPH
    CLI --> OUT
    MCP --> OUT
    API --> OUT
    OUT --> GRAPH
    MCP -->|control-plane services| API
    GW -->|auth, policy and audit stores| API
    API --> STORES
    CLI -->|local SQLite| STORES
    STORES -.->|implements graph/ports.py| GRAPH
    SCAN --> CORE
    GRAPH --> CORE
    OUT --> CORE
    API --> CORE
```

| Entry point | Start with | Auth and tenant boundary | Persistence |
|---|---|---|---|
| CLI / CI / Docker | `agent-bom scan .` | local process; provider credentials supplied by the operator | local artifacts; SQLite when enabled |
| MCP server | `agent-bom mcp server` | MCP transport auth and strict tool arguments | local or control-plane stores, by mode |
| REST API + UI | `agent-bom serve` or Helm | middleware: authentication (API key, OIDC, SAML, trusted proxy), RBAC (`rbac.py`), tenant scope, body and rate limits, audit | SQLite single node; Postgres with row-level security for shared deployments |
| Gateway / proxy | `agent-bom proxy …` or `agent-bom gateway serve` | listener auth, policy, detectors, rate limits, audit | runtime audit stores; optional control-plane sink |

See the [end-to-end evidence workflow](#end-to-end-evidence-workflow) and [repository map](PROJECT_STRUCTURE.md).

## Layers and dependency rules

The package is not yet strictly layered: the graph and gateway still import some
API adapters (stores, auth). [`scripts/check_architecture.py`](../scripts/check_architecture.py)
runs in `make preflight` and CI and enforces two kinds of rule.

**Hard rules (always zero; CI fails on any violation):**

- `core/` imports only `core/`, the standard library and third-party packages.
- `api/` never imports the CLI (`cli/`).
- Graph services and ports (`graph/ports.py`, `graph/correlation_service.py`)
  import no storage adapters (`api/`, `db/`). Report projections
  (`graph/*_projection.py`, `graph/build_*.py`) import neither the graph builder
  nor `api/`.
- Gateway and runtime services never import their composition root
  (`gateway_server.py`); `runtime/gateway_relay.py` and
  `runtime/gateway_policy_reload.py` import no API adapters.
- `mcp_tools/operator/` registrations receive server bindings and never import
  `mcp_server*.py`.
- Tenant-dispatching workers (scheduler, connection scheduler, side-scan
  scheduler, graph persistence, auto-correlation, job reconciliation) switch
  tenants only through `api/tenant_worker.py`.
- Shared decisions have one owner module: tenancy, severity, CVSS parsing,
  package identity, version ordering, credential policy and gateway auth each
  live in a named file (`OWNED_FUNCTIONS` in the checker).

**Ratcheted debt (per-file counts in
[`scripts/architecture-baseline.json`](../scripts/architecture-baseline.json)
may only shrink; new files start at zero):** imports of `api/` from non-API
modules (tracked separately for `graph/`), imports inside function bodies other
than optional-extra SDKs, raw environment reads outside `config.py` and
`core/settings.py`, broad `except` handlers, files over 600 lines, functions over
80 lines and cyclomatic complexity over 15.

---

## Product surfaces

Read the architecture as three cooperating paths: local scanning, a self-hosted
control plane, and runtime enforcement. They reuse lower-level services and
evidence contracts, but they do not all traverse the same process or HTTP seam.
This diagram is intentionally a product map, not a full module graph.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/architecture-dark.svg">
  <img alt="agent-bom architecture: read-only sources feed scanning and enrichment, then unified Finding and UnifiedGraph evidence flows through the self-hosted API, scheduler, event intake, gateway, and MCP surfaces to people, agents, and export artifacts" src="images/architecture-light.svg">
</picture>

```mermaid
flowchart TB
    Sources["1. Evidence sources\nRepos, lockfiles, SBOMs\nAgents, MCP servers, tools\nCloud, IaC, containers, GPUs\nRuntime proxy and gateway events"]
    Model["2. Shared evidence model\nInventory\nFindings + enrichment\nSecurity graph\nAudit + provenance"]
    Surfaces["3. Product surfaces\nLocal scan: CLI, Docker, GitHub Action\nControl plane: REST API, UI, fleet, Helm\nRuntime enforcement: MCP server, proxy, gateway, Shield"]
    Outputs["4. Decisions and artifacts\nDeveloper gates: terminal, SARIF, HTML\nSecurity triage: blast radius, graph paths\nGovernance: compliance evidence, audit trail\nOperations: fleet state, runtime blocks"]

    Sources --> Model --> Surfaces --> Outputs
```

| Surface | First command | Primary artifact | Production move |
|---|---|---|---|
| Local scan | `agent-bom scan .` | findings, SBOM, SARIF, HTML, graph export | GitHub Action or Docker scan in CI |
| Control plane | `agent-bom scan -p . --push-url ...` | fleet inventory, scan jobs, graph state | Helm/EKS with Postgres and tenant auth |
| Runtime enforcement | `agent-bom proxy ...` or `agent-bom mcp server` | audit JSONL, policy decisions, blocks | gateway/proxy sidecars and Shield SDK |

For a repo-level map of where each layer lives in `src/agent_bom/`, see
[`PROJECT_STRUCTURE.md`](PROJECT_STRUCTURE.md). For role-based entry paths,
see [`FIRST_RUN.md`](FIRST_RUN.md).

---

## Execution paths and persistence

The CLI invokes scanner libraries directly. Browser and SDK traffic crosses the
HTTP middleware and FastAPI boundary. MCP server mode exposes shared services
through MCP transports. Runtime proxy/gateway traffic crosses a separate policy
and audit boundary. This distinction matters for auth, failure modes, and
deployment sizing.

```mermaid
flowchart TB
    subgraph entry["Entry points"]
        CLI["CLI · CI · Docker"]
        UI["Next.js UI · SDK clients"]
        MCP["MCP clients"]
        TRAFFIC["Runtime MCP/tool traffic"]
    end
    subgraph execution["Execution boundaries"]
        CORE["Python scanner, enrichment,\ncorrelation + graph services"]
        MW["HTTP middleware\nauth · RBAC · tenant · limits · audit"]
        API["FastAPI routes + control-plane services"]
        MCPS["MCP server + shared services"]
        GATE["Gateway / proxy\npolicy · detectors · audit"]
    end
    subgraph operational["Primary operational persistence"]
        SQLITE["SQLite\nlocal / single-node"]
        POSTGRES["Postgres + RLS\nshared / multi-replica"]
    end
    subgraph optional["Optional specialized persistence"]
        NEPTUNE["Neptune\ngraph backend"]
        CLICKHOUSE["ClickHouse\nanalytics"]
        SNOWFLAKE["Snowflake\nselected warehouse/store paths"]
    end

    CLI --> CORE
    UI --> MW --> API --> CORE
    MCP --> MCPS --> CORE
    TRAFFIC --> GATE
    CORE --> SQLITE
    CORE --> POSTGRES
    GATE --> SQLITE
    GATE --> POSTGRES
    CORE -. optional graph .-> NEPTUNE
    CORE -. optional analytics .-> CLICKHOUSE
    API -. selected protocols .-> SNOWFLAKE
```

SQLite and Postgres implement the primary transactional and graph paths.
Neptune and ClickHouse are specialized options, not interchangeable control-
plane databases. Snowflake supports selected job/fleet/schedule/exception/policy
and warehouse-native paths; consult the backend parity matrix before deployment.
[Storage backends](STORAGE_BACKENDS.md) declares the support tier of each:
Postgres and SQLite are supported, ClickHouse is an analytics sink only, and the
Snowflake control-plane stores and Neptune graph backend are experimental.

Pushed-result rollback on SQLite and Postgres checks a server-generated snapshot
generation under the same database write lock used by persistence. A failed push
can remove only its own generation; a concurrent replacement, pre-existing
snapshot, or unknown ownership is preserved. Failure returns HTTP 503 and does
not acknowledge the push as committed. This is compensation across job, endpoint,
and graph stores, not a single transaction across all three stores. Experimental
Neptune rejects generation-owned push persistence before writing because it does
not implement this atomic ownership contract; use SQLite or Postgres for pushes.

---

## Implementation stack

The scanner, CLI, API, MCP server, gateway/proxy, parsers, enrichment, graph,
IaC, and CIS engines are Python 3.11+. The human cockpit is a separate
Next.js/React TypeScript application in `ui/`; therefore the full product is not
single-language. There is no mandatory Rust/Go/CGo extension on the scan path.
Disk-image scans use native `dpkg` / RPM parsers
(`src/agent_bom/filesystem.py`); the `syft` Go binary is opt-in only as a
tar-archive fallback for VM-style images.

Operational consequences:

- The Python engine has one primary dependency/SBOM surface; the UI has its own
  pinned Node.js toolchain and lockfile.
- Wheels build cleanly on `linux/amd64` and `linux/arm64` — no per-arch native toolchain.

To measure graph reads during finding ingestion, follow the
[Docker workload prerequisites](perf/graph-mixed-load.md), then run
`uv run python scripts/run_graph_mixed_scale_evidence.py --output /tmp/graph-mixed-evidence`
from the repository root. Inspect `receipt.json` for source identity, failed
requests, latency, CPU/memory use and measured read/write overlap. The synthetic
SQLite fixture does not establish production capacity. Repeat with representative
data shape, sustained load and the intended database before setting an SLO.

Forward-looking runtime note:

- An **optional Go sidecar** for proven hot paths (high-concurrency gateway
  relay, long-lived collectors) is an accepted direction — see
  [ADR-009](decisions/009-python-primary-go-sidecar-later.md). It is **not**
  required on the scan path today and is not a second product edition.
- `sdks/go` is a **control-plane CLIENT SDK** for calling the API. It is not a
  second runtime engine alongside the Python scanners, connectors, MCP server,
  or proxy/gateway.


---

## Data flow: one scan request

A single scan request walks discovery → extraction → scan → finding → graph →
outputs. The same lower libraries serve the CLI and the API.

```mermaid
flowchart LR
    REQ["Scan request\n(repo / path / image /\nSBOM / MCP config / URL / cloud)"]
    DISC["Discovery\nfind agents, MCP servers, targets"]
    EXT["Extraction\nparse packages, manifests, configs"]
    SCAN["Scan\nOSV batch + advisories"]
    ENR["Enrichment\nCVSS · EPSS · KEV · GHSA · compliance"]
    FIND["Unified Finding\nnormalized, deduped, scored"]
    GRAPH["UnifiedGraph\npackage → finding → server → tool → cred → agent"]
    OUT["Outputs\nconsole · SARIF · SBOM · HTML · graph export · webhooks"]

    REQ --> DISC --> EXT --> SCAN --> ENR --> FIND --> GRAPH --> OUT
```

**Value at each hop:** discovery finds shadow AI you did not know to ask about ·
extraction reads 15 ecosystems with one command · enrichment ranks by real-world
exploitability, not just CVSS · the graph makes "which agent does this reach?"
answerable · outputs land in the gate, ticket, or SIEM you already run.

---

## Tenant-bound workers

Tenant-bound worker calls validate an explicit tenant and suspend inherited
PostgreSQL maintenance bypass for the duration of the call. Both the tenant and
the caller's maintenance context are restored after success or failure. A tenant
worker cannot open a maintenance connection using inherited authority;
such attempts fail closed before pool access. Cross-tenant
dispatch remains an explicit maintenance operation outside the tenant callback.

Recurring scans, connection event drains, side scans, automatic correlations and
job reconciliation use that same scope, including SQLite deployments. A malformed
tenant is rejected before dispatch; it never selects the default tenant. Async
scopes restore authority on cancellation as well as errors. Graph persistence
binds enrichment, writes and post-commit notifications to the job tenant and
rejects a graph with a different owner before opening its store. Existing explicit
`default` tenants remain supported; global maintenance discovery stays separate.

---

## Auth and connections

Brokered control-plane sources use **connect once, act through the stored
connection reference**. Standalone CLI scans remain independent and use local
files or explicitly configured provider credentials.

- **Humans** sign in via OAuth / OIDC / SAML SSO (standard providers plus a
  Snowflake OAuth authorization-code + PKCE flow), with SCIM provisioning —
  `src/agent_bom/api/{oidc,saml,scim}.py`, `src/agent_bom/api/snowflake_oauth.py`.
- **Agents / CI** use scoped API keys / tokens.
- **Sources** (AWS, Azure, GCP, Snowflake) are onboarded once via read-only,
  agentless, brokered connectors — one least-privilege managed role per source,
  short-lived brokered credentials (e.g. AWS `sts:AssumeRole`), and write-only
  secrets (encrypted at rest, never read back). Scheduled or operator-triggered
  control-plane collection can then reuse that connection.

API auth mode, tenant scope, RBAC, and audit are enforced in
`src/agent_bom/api/middleware.py`. MCP and runtime modes have separate transport
and policy controls. Provider grants and setup are in
[`CLOUD_CONNECT.md`](CLOUD_CONNECT.md); the enterprise auth surface and
environment knobs are in [`TRUST.md`](TRUST.md).

---

## Input and output formats

agent-bom is format-agnostic on both ends: ingest whatever evidence exists,
emit whatever the next tool consumes.

```mermaid
flowchart LR
    subgraph INPUTS["Inputs - no pre-instrumentation required"]
        I1["Repo / path"]
        I2["Container image"]
        I3["SBOM"]
        I4["MCP config"]
        I5["Repo URL"]
        I6["Cloud account"]
        I7["IaC files"]
    end
    CORE["Normalized findings\nplus graph/evidence contracts"]
    subgraph OUTPUTS["Outputs - drop into the tool you already run"]
        O1["SARIF - code scanning"]
        O2["CycloneDX - SBOM"]
        O3["SPDX - SBOM"]
        O4["OCSF - SIEM"]
        O5["HTML / PDF - review"]
        O6["JSON / CSV - automation"]
        O7["Webhooks - alerting"]
    end

    I1 & I2 & I3 & I4 & I5 & I6 & I7 --> CORE
    CORE --> O1 & O2 & O3 & O4 & O5 & O6 & O7
```

| Input | Value | Output | Value |
|---|---|---|---|
| Repo / path | scan source where it lives | SARIF | native code-scanning ingest |
| Container image | catch base-image + layer risk | CycloneDX / SPDX | portable SBOM for downstream tooling |
| SBOM | re-score an existing inventory | OCSF | normalized SIEM events |
| MCP config | map the agent ↔ server ↔ tool mesh | HTML / PDF | human-reviewable evidence |
| Repo URL | scan code you have not cloned | JSON / CSV | machine-readable for pipelines |
| Cloud account | read-only estate + CIS posture | Webhooks | push to alerting / ticketing |
| IaC files | block unsafe infra pre-deploy | | |

---

## Scan pipeline

Sequence of operations from invocation to report.

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Discovery
    participant Scanner
    participant Enrichment
    participant BlastRadius
    participant Reporter

    User->>CLI: agent-bom scan [options]
    CLI->>Discovery: Detect MCP configs, images, clouds
    Discovery-->>CLI: Agents, servers, packages, tools

    CLI->>Scanner: Package list
    Scanner->>Scanner: OSV batch query
    Scanner-->>CLI: Raw CVE results

    CLI->>Enrichment: CVE IDs
    Enrichment->>Enrichment: NVD CVSS · EPSS · CISA KEV · GHSA
    Enrichment-->>CLI: Enriched vulnerabilities

    CLI->>BlastRadius: Vulns + topology
    BlastRadius->>BlastRadius: package → finding → server → agent → creds → tools
    BlastRadius->>BlastRadius: Tag 15 frameworks + attach AISVS benchmark
    BlastRadius-->>CLI: Scored + tagged findings

    CLI->>Reporter: Full results
    Reporter-->>User: Console / JSON / SARIF / HTML / SBOM
```

### Component model and extensibility direction

The pipeline is built from four component roles: **scanners** (discover and
produce raw findings), **enrichers** (add CVSS/EPSS/KEV/GHSA, compliance, cloud
and cost context), **matchers/correlators** (`correlate.py`,
`cross_env_correlation.py`, graph overlays), and a **reporter**. Scanner drivers
are already registered through `scanners/registry.py` with capability metadata
(surfaced by `agent-bom capabilities`), and `api/pipeline.py` (`ScanPipeline`,
`_run_scan_sync`) runs the stages and emits per-step DAG events.

Two seams are being formalized so new sources and detections plug in without
editing core orchestration:

- a **router** that resolves an input or connected source (path, image ref,
  cloud credential, MCP config, ingested SARIF) to the scanner and provider
  drivers that handle it, consolidating selection logic currently split across
  the CLI, the pipeline, and `scanners/__init__.py`; and
- an **orchestrator** that runs registered `scan → enrich → correlate → graph →
  findings` stages, with enrichers and matchers registered through the same
  capability-metadata pattern scanners already use.

This keeps detection-as-code rule packs and additional providers additive at the
registry boundary rather than as edits to the scan path.

---

## Blast radius propagation

How one CVE propagates through the AI agent stack.

```mermaid
graph LR
    CVE["CVE-2025-XXXX\nCRITICAL · CVSS 9.8"]
    PKG["Vulnerable Package\nnpm / PyPI / Go"]
    SRV["MCP Server\nunverified · root"]

    AGT1["Cursor IDE\n4 servers · 12 tools"]
    AGT2["Claude Desktop\n3 servers · 8 tools"]

    CRED["ANTHROPIC_KEY\nAWS_SECRET · DB_URL"]
    TOOL["query_db · read_file\nwrite_file · run_shell"]

    CVE -->|affects| PKG
    SRV -->|depends_on| PKG
    SRV -->|vulnerable_to| CVE
    AGT1 & AGT2 -->|uses| SRV
    SRV -->|exposes_cred| CRED
    SRV -->|provides_tool| TOOL
    CRED -->|reaches_tool| TOOL

    style CVE fill:#dc2626,color:#fff
    style PKG fill:#ea580c,color:#fff
    style SRV fill:#d97706,color:#fff
    style AGT1 fill:#2563eb,color:#fff
    style AGT2 fill:#2563eb,color:#fff
    style CRED fill:#7c3aed,color:#fff
    style TOOL fill:#059669,color:#fff
```

**Color key:** Red = CVE · Orange = Package · Amber = Server · Blue = Agent · Purple = Credentials · Green = Tools

The full contract for what the graph promises and what it does not — entity types, edge kinds, scaling tiers, re-baseline procedure, and known coverage gaps — is in [docs/graph/CONTRACT.md](graph/CONTRACT.md).

### Estate-scale roll-up

Past a few hundred nodes a flat topology graph is unreadable. The estate is
organized as a `CONTAINS` containment tree (org → account/folder/project → app
→ resource), and `src/agent_bom/graph/rollup.py` collapses the graph along that
tree to a handful of top-level container nodes — each carrying aggregate
descendant counts, a by-type breakdown, worst-severity, a per-severity
histogram, and internet-exposed / toxic-combination flags propagated from every
descendant. The UI (and `GET /v1/graph/rollup`) drills down one level at a time
instead of loading the whole estate, with an attack-path-first view that returns
the nodes on materialized attack paths first. A container workload rolls up what
its image ships: the packages it `depends_on` and the image it runs (`depends_on`
from Kubernetes, `runs` from an image-digest match), so a workload's badge
counts its image CVEs. The roll-up is a pure read over
the existing `UnifiedGraph` — no new collection. Two further overlays enrich the
same graph: an ASPM layer (`aspm_overlay.py`) that organizes AppSec findings
around `APPLICATION` nodes, and a FinOps layer (`cost_overlay.py`) that fuses
LLM spend onto nodes and rolls it up along `CONTAINS` into `subtree_cost_usd`.

---

## Compliance tagging

Every finding is tagged against curated compliance frameworks, grouped into four families. OWASP AISVS is exposed as a separate benchmark result with per-check evidence. The bundled mappings are a curated **evidence helper** — a subset of each framework focused on AI/MCP/agent risk-relevant controls — not a certification claim, audit opinion, or complete catalog. See [Coverage per framework](#coverage-per-framework) below for the generated control counts.

```mermaid
graph LR
    F["Finding\nCVE + severity + context"]

    subgraph OWASP["OWASP"]
        O1["LLM Top 10"]
        O2["MCP Top 10"]
        O3["Agentic Top 10"]
        O4["AISVS v1.0"]
    end

    subgraph NIST["NIST / FedRAMP"]
        N1["AI RMF 1.0"]
        N2["CSF 2.0"]
        N3["800-53 Rev 5"]
        N4["FedRAMP"]
    end

    subgraph INTL["Regulatory"]
        I1["EU AI Act"]
        I2["ISO 27001"]
        I3["SOC 2"]
        I4["CIS Controls v8"]
        I5["CMMC 2.0"]
    end

    ATL["MITRE ATLAS"]

    F --> OWASP & NIST & INTL & ATL

    T["Tagged Finding\n14 controls attached"]
    OWASP & NIST & INTL & ATL --> T

    style F fill:#dc2626,color:#fff
    style T fill:#059669,color:#fff
```

### Coverage per framework

agent-bom ships a curated control set per framework, sized to the AI/MCP/agent threat surface rather than a generic compliance scanner's full catalog. Numbers below count the controls that are **bundled and actively mapped** by the canonical metadata in `src/agent_bom/compliance_coverage.py`; AISVS is counted from the benchmark check registry. They are intentionally a subset; consult each framework's source standard for full coverage.

<!-- compliance-coverage:start -->
| Family | Framework | Bundled controls | Source-standard size (approx.) | What's covered |
|---|---|---|---|---|
| OWASP | LLM Top 10 (2025) | 10 / 10 | 10 | Applicability overlay (not scored): risks evidenced by observed AI/LLM findings |
| OWASP | MCP Top 10 (2025) | 10 / 10 | 10 | Applicability overlay (not scored): risks evidenced by observed MCP findings |
| OWASP | Agentic Top 10 (2026) | 10 / 10 | 10 | Applicability overlay (not scored): risks evidenced by observed agentic findings |
| OWASP | AISVS v1.0 | 9 checks | ~50 verification reqs | Programmatically verifiable subset (AI-4/5/6/7/8 categories) |
| NIST / FedRAMP | AI RMF 1.0 | 10 subcategories | ~70 | Govern / Map / Measure / Manage controls relevant to AI supply chain + MCP |
| NIST / FedRAMP | CSF 2.0 | 15 categories | ~108 | Supply-chain, identity, asset, monitoring categories |
| NIST / FedRAMP | 800-53 Rev 5 | 29 controls | ~1,006 | Vulnerability-driven mapping (RA-5, SI-2, etc.); not a complete catalog |
| NIST / FedRAMP | FedRAMP Moderate | 25 controls | ~325 | Subset of 800-53 controls in the Moderate baseline |
| MITRE | ATLAS | 65 techniques | ~90 | Applicability overlay (not scored): source-backed technique associations for findings; catalog size is not detection coverage or proof of attacker behavior |
| MITRE | ATT&CK Enterprise | 691 techniques | ~700 | Applicability overlay (not scored): techniques MITRE's CWE → CAPEC → ATT&CK data associates with the weaknesses observed in the estate |
| Regulatory | EU AI Act | 6 articles | ~113 | Articles 9/10/12/14/15/17 (risk mgmt, data governance, record-keeping, human oversight, accuracy/robustness/cybersecurity, QMS); technical evidence only, not a legal classification |
| Regulatory | ISO/IEC 27001:2022 | 27 Annex A controls | 93 | Supplier, vulnerability, cryptography, secure-dev, evidence collection; identity, access, malware and logging controls reached through NIST's SP 800-53 crosswalk |
| Regulatory | SOC 2 TSC | 9 criteria | ~64 | Common Criteria 6.x / 7.x / 8.x / 9.x (access, monitoring, change mgmt, vendor risk) |
| Regulatory | CIS Controls v8 | 10 safeguards | 153 | Software inventory, vulnerability mgmt, secure-dev (CIS 02 / 07 / 16) |
| Regulatory | CMMC 2.0 Level 2 | 17 practices | 110 | RA / SI / SC / CM / AC / IA practices most relevant to vulnerable-package risk |
| Regulatory | PCI DSS v4.0 | 12 sub-requirements | 12 top-level requirements | Requirements 2, 6, 8, 11, 12 for vulnerable-package and evidence risk |
<!-- compliance-coverage:end -->

The bundled list is editable: see `src/agent_bom/compliance_coverage.py` for the framework metadata and `src/agent_bom/compliance_utils.py` for the `BlastRadius` field map. The UI consumes the same API response shape, so product coverage and dashboard controls should stay aligned with these catalogs.

---

## Integration

How agent-bom fits into CI/CD, runtime, cloud, and enterprise tooling.

```mermaid
graph TB
    AB["agent-bom\nCore Engine"]

    CI["CI/CD\nGitHub Actions · Policy Gate · SARIF Upload · JS supply-chain guard"]
    RT["Runtime\nMCP Proxy · Docker Sidecar · OpenTelemetry"]
    HOSTS["MCP Hosts\n30 client types"]
    CLOUD["Cloud Providers\nAWS · Azure · GCP · Snowflake"]
    ENT["Enterprise\nSIEM · Slack · Jira · Webhooks · Prometheus"]

    CI -->|scan step| AB
    RT -->|intercept / monitor| AB
    HOSTS -->|config discovery| AB
    CLOUD -->|API discovery| AB
    AB -->|alerts / tickets / metrics| ENT

    style AB fill:#2563eb,color:#fff
```

---

## Key modules

| Module | Path | Responsibility |
|--------|------|----------------|
| CLI | `src/agent_bom/cli/` | Click entry point, command dispatch |
| Discovery | `src/agent_bom/discovery/__init__.py` | MCP client config discovery (29 first-class client types plus dynamic/project surfaces) |
| Parsers | `src/agent_bom/parsers/__init__.py` | Package extraction + MCP registry lookup |
| Scanners | `src/agent_bom/scanners/__init__.py` | OSV batch scan + CVSS + compliance tagging |
| Enrichment | `src/agent_bom/enrichment.py` | NVD + EPSS + CISA KEV enrichment |
| Models | `src/agent_bom/models.py` | Core data models (Package, Vulnerability, Agent, BlastRadius) |
| Output | `src/agent_bom/output/__init__.py` | JSON, CycloneDX, SARIF, SPDX, console |
| Policy | `src/agent_bom/policy.py` | Policy-as-code engine (17 conditions) |
| Proxy | `src/agent_bom/proxy.py` | Runtime MCP proxy (7 inline detectors) |
| MCP Server | `src/agent_bom/mcp_server*.py` | FastMCP server (101 tools across core, operator, runtime-catalog, and specialized modules) |
| Cloud | `src/agent_bom/cloud/` | AWS, Azure, GCP, Snowflake, Databricks, ClickHouse estate inventory; CIS posture where published and Databricks security best practices |
| Cloud side-scan | `src/agent_bom/cloud/side_scan.py`, `src/agent_bom/cloud/side_scan_targets.py`, `src/agent_bom/cloud/side_scan_lifecycle.py`, `src/agent_bom/cloud/side_scan_provider_adapters.py` | Agentless workload side-scan (CWPP) — AWS EBS plus injected-SDK Azure Managed Disk and GCP Persistent Disk lifecycle adapters with durable ownership/cleanup state; Azure/GCP share CLI, REST, MCP, UI, and scheduler surfaces plus SQLite/Postgres lifecycle persistence. Credentialed live-cloud proof remains outstanding. |
| Registry sweep | `src/agent_bom/cloud/registry_sweep.py` | Registry-wide image enumeration + scan (ECR/ACR/GAR), digest-deduped, capped |
| Audit trail | `src/agent_bom/cloud/audit_trail.py` | Read-only CloudTrail/Activity Log/Cloud Audit ingest → behavioral `ACCESSED`/`INVOKED` graph edges (counts only) |
| Asset Tracker | `src/agent_bom/asset_tracker.py` | Persistent vuln tracking — first_seen, resolved, MTTR |
| Context Graph | `src/agent_bom/context_graph.py` | Lateral movement analysis — see [Graph Contract](graph/CONTRACT.md) for entity/edge coverage, accuracy guarantees, and scaling boundaries |
| Graph overlays | `src/agent_bom/graph/` | `rollup.py` (estate-scale `CONTAINS` roll-up + drill-down), `aspm_overlay.py` (application correlation), `cost_overlay.py` (LLM-spend fusion) |
| Remediation | `src/agent_bom/remediation.py` | Advisory-only fixes with least-privilege-to-apply (`applied`/`auto_remediation` always false) |
| Guard | `src/agent_bom/guard.py` | Pre-install CVE scan for pip/npm packages |

---

## Module notes

Ownership and failure behavior for modules whose boundaries are enforced by
`scripts/check_architecture.py`.

### Graph construction

- `graph/build_input.py` adapts serialized report evidence once into
  `GraphBuildInput`, which carries only graph evidence sections; unrelated report
  output is excluded. `graph/builder.py` composes named stages over it.
- Each evidence type has one projection owner: agents and servers
  (`agent_projection.py`), credential slots (`credential_projection.py`), blast
  radius (`blast_projection.py`), cloud benchmarks (`benchmark_projection.py`),
  training assets (`training_projection.py`), static findings
  (`finding_projection.py`), package and advisory provenance
  (`package_projection.py`), runtime identity and incidents
  (`runtime_projection.py`).
- `graph/build_indexes.py` holds indexes for one build with no shared tenant
  state. `graph/build_analysis.py` orders identity and topology analysis before
  attack paths, technique mappings, application risk and cost. An optional
  overlay failure is isolated and recorded in the analysis status.
- `graph/cloud_context.py` normalizes provider inventory, recorded exposure,
  account ownership, environment labels and identity-policy inputs. It keeps
  unknown values and source evidence; it does not collect cloud data or decide
  effective authorization.
- Static package reachability and runtime observations use distinct evidence
  fields and relationship types.
- Report callers use `build_unified_graph_from_report`; callers with prepared
  evidence use `build_unified_graph(GraphBuildInput(...))`. Both run the same
  ordered stages into an in-memory or store-backed container.

### Graph persistence

Graph services depend on the typed `graph/ports.py` contract
(`GraphStoreProtocol`). The SQLite (`db/graph_store.py`) and Postgres
(`api/postgres_graph.py`) adapters implement the same snapshot, paging, tenant
and generation contract.

### Audit and analytics boundary

Durable audit writes use the audit backend directly and obtain tenant context
from the PostgreSQL session module. They do not initialize graph or job stores.
`api/storage/analytics.py` owns the optional analytics sink, shared by API
startup and audit writers. The API store facade retains its getter/setter
contracts; lifecycle inspection does not create a default sink. Primary audit
write failures still propagate, while optional analytics synchronization remains
best effort. This boundary does not add protection against an actor controlling
both audit records and their signing/checkpoint material.

Read-only POST operations have exact authorization policies. Adding a child
operation requires its own policy or an applicable stronger family policy;
read scope alone does not grant a future mutation. API-key and browser-session
requests enforce the same table before invoking handlers.

### MCP operator tools

Operator registrations live in `mcp_tools/operator/` (findings, scanning,
graphs, benchmarks, runtime, identity, governance). `mcp_server_operator_tools.py`
composes them in public registration order with one immutable
`OperatorToolBindings` object (`mcp_tools/operator/bindings.py`) that supplies
authenticated dispatch and scan/output adapters. Tool schemas, annotations and
write-scope requirements belong to the public MCP contract and are checked
against the live server catalog.

### Gateway

- `gateway_server.py` is the composition root and owns task startup,
  cancellation and shutdown.
- `api/gateway_auth.py` (HTTP authentication), `api/gateway_request.py`
  (bounded request context), `api/gateway_rate_limit.py` (shared rate-limit
  selection), `api/gateway_policy.py` (tenant policy and control-plane bundle
  evaluation) and `api/gateway_forward.py` (authorized forwarding, durable tool
  admission, trace propagation, response scanning).
- `runtime/gateway_*` holds transport pooling, audit delivery and settings;
  `runtime/gateway_policy_reload.py` owns policy state, reload locking and
  polling through injected loaders.

Failure behavior:

- A method policy keeps its last valid version after a reload error. A firewall
  reload error marks that lane unavailable, so enforcement fails closed. A
  policy that never loaded stays unavailable until a load succeeds.
- Audit admission failure denies the tool call before any upstream effect.
  Audit delivery failure after an upstream outcome keeps the outcome and adds
  `X-Agent-BOM-Audit-Delivery: degraded`; it does not return a retryable 500.
- Visual scanning is opt-in. Once enabled, a scan or redaction timeout, or a
  detector exception, withholds the response as incomplete: the JSON-RPC error
  records that the upstream call completed and is not automatically retryable,
  and HTTP stays 200. A redaction event is emitted only after replacement
  content is ready.
- Authentication-store failure denies traffic. A configured shared rate limiter
  never falls back to process-local state when it fails to initialize.

## End-to-end evidence workflow

The product begins with read-only intake from repositories and CI, developer
workstations or enrolled endpoints, images and Kubernetes, cloud and data
platforms, and MCP/runtime surfaces. It normalizes those observations into the
same `Finding` + `UnifiedGraph` model, correlates reachable blast radius, and
then carries ownership, remediation, and verification state to outputs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/workflow-dark.svg">
  <img alt="agent-bom end-to-end evidence workflow from supported sources through collection, normalization, correlation, ownership, remediation, verification, reports, control plane, and runtime policy" src="images/workflow-light.svg">
</picture>

Collectors normally emit normalized evidence and explicit completeness.
Optional content inspection, remote scanning, enrichment and export have their
own permission and egress boundaries; see [Trust](TRUST.md). A permission denial, unsupported collector, or partial scan stays
partial or unavailable; it is never shown as observed or clean.

## What the graph represents

An entity is a package, workload, repository, agent, tool, identity, or other
resource. A directed relationship records how two entities connect, such as
"depends on", "runs as", or "has permission". A path is an ordered sequence of
those relationships. Each relationship retains its source and whether it was
observed, inferred, or modeled; a drawn connection alone is not exploit proof.
Inventory is the list of entities. The graph adds the relationships needed to
explain which findings can affect which systems.

Imported SBOM inventory appears as a source artifact linked to its packages and
findings. Package names alone do not establish applications, running agents, MCP
servers, tool access, or credentials. New scans use this classification; retained
snapshots keep their original evidence and can be compared with a fresh scan.

`UnifiedGraph` is the canonical graph contract for normalized entities,
relationships, scope, and analysis completeness. `ContextGraph` is the local
agent/MCP context builder that can project into that contract; it is not a
separate source of observed cloud truth. **Mesh** focuses on shared agent and
MCP relationships. **Evidence** refers to the receipts supporting a relationship;
**Current**, **Proposed**, and **Difference** describe the comparison views.
Proposed state remains modeled until independently observed. See the
[graph contract](graph/CONTRACT.md) for the complete vocabulary and guarantees.

## How independent scans become path proof

Retained same-tenant graph snapshots can be correlated with
`agent-bom graph-correlate create`. The run requires an explicit freshness
bound and joins compatible, scoped canonical identities: package PURLs,
repository commit/path identities, Kubernetes UIDs, and provider resource or
runtime IDs with their tenant and account/cluster scope. Shared OCI digests
bind image artifacts; they do not merge permission-bearing runtime occurrences.
Missing runtime identity stays snapshot-scoped. Labels, similar names, and
mutable image tags never create a cross-source join.

The output is one immutable correlation snapshot with a hash-bound manifest of
every input receipt, its source kinds, timestamp, digest, counts, and freshness.
Confirmed attack paths require every hop to be directed, traversable, and
provenance-backed. Structural candidates remain visible as lower-confidence
exposure paths, and limited analysis stays labeled rather than presented as
complete.

The credential-free [reference evidence lab](../examples/reference-evidence-lab/README.md)
proves this loop with real dependency, SBOM, Kubernetes IaC, and MCP parsers,
bundled-advisory output for `pillow@9.0.0` / `CVE-2023-4863`, a strict modeled
identity input, and live local JSON-RPC gateway allow/block smokes. Its label is
**Reference evidence lab — modeled local infrastructure**; it is not buyer or
live-cloud evidence.

## Why it's different: symbol-level CVE reachability

Most scanners stop at "this package has a CVE." `agent-bom` joins the
CVE-affected symbols from OSV/GHSA advisories to your call graph, so you see the
subset that is actually reachable from your code — typically a fraction of the
raw match count — and then fuses that verdict into the agent graph. A reachable
CVE in a package an MCP server exposes to an agent that holds a credential is a
different risk than the same CVE sitting in dead code, and the product treats it
that way.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/blast-radius-dark.svg">
  <img alt="agent-bom blast radius: one vulnerable package fanning out through finding, MCP server, agent, credentials, and reachable tools" src="images/blast-radius-light.svg">
</picture>

That drilldown — package to finding to MCP server to agent to credentials and
reachable tools — is the product's center of gravity. Everything else exists to
produce and act on it. Function-level de-noising joins OSV/GHSA affected symbols
to Python, npm, Go, Java, Rust, and Ruby call graphs when `--project` AST
analysis is available; the CVE/CWE/CPE identifiers ride along on the
reachability verdict. See [`VULNERABILITY_MATCHING.md`](VULNERABILITY_MATCHING.md)
for the mechanics.

## The three product lanes

Read it as three ways to use the same evidence model: **scan** locally or in CI,
**centralize** evidence in a self-hosted control plane, and **enforce** runtime
tool calls through the optional gateway. Every lane uses `Finding` +
`UnifiedGraph`; sidebar **Findings** is a triage queue inside the control plane,
not a separate product lane.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/how-it-works-dark.svg">
  <img alt="agent-bom three product lanes: local and CI scanning, a self-hosted control plane, and optional runtime gateway enforcement on one Finding and UnifiedGraph model" src="images/how-it-works-light.svg">
</picture>

| Lane | What happens | Key output |
|---|---|---|
| **1. Scan** | Read-only intake from repos, CI, images, IaC, MCP configs, and cloud accounts. Enrichment joins OSV / GHSA / NVD / KEV / EPSS and scores symbol-level CVE reachability. | SARIF, SBOM, HTML, JSON, and graph exports |
| **2. Centralize** | `agent-bom serve` runs the self-hosted dashboard, Findings queue, REST API, fleet inventory, audit evidence, and Postgres-backed shared state. | reviewed posture, evidence history, and exports |
| **3. Enforce** | `agent-bom gateway serve` applies allow / warn / block policy to live MCP tool calls and records signed audit evidence. | runtime decisions and audit trail |

The scan lane computes symbol-level reachability; `UnifiedGraph` turns it into
blast radius across agents, MCP servers, packages, credentials, and tools. The
control plane and gateway consume that same evidence instead of rebuilding it.
Graph-derived enforcement remains globally `off` by default. An operator can
poll a signed, expiring runtime-facts bundle and retain the last valid bundle;
legacy missing-evidence behavior is `allow`, while
`--graph-reachability-failure-mode deny` is the explicit strict choice. Signed
v2 bundles bind the immutable correlation output and expose analysis
completeness; strict mode rejects missing, replaced, purged, or bounded output.

## Operator telemetry and runtime evidence

The API preserves W3C trace context and can export configured operator spans
over OTLP/HTTP. Trace ingest is a separate path that can retain runtime
evidence. Emitting a span or receiving a transport receipt does not by itself
verify the producer or an observed downstream effect. See
[observability configuration](OBSERVABILITY_METRICS.md),
[managed trace collection](TRACE_CONNECTIONS.md), and
[runtime evidence boundaries](RUNTIME_REFERENCE.md).
