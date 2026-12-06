# How agent-bom works, on one page

agent-bom answers one question: **which AI agents can reach which vulnerable
packages and credentials, through which MCP servers and tools, and which of
those paths should be fixed first.** It does that read-only, without installing
anything on the systems it inspects.

Most of the repository is optional collectors, formats and integrations. The core
is a staged pipeline of about ten modules.

## The core pipeline

`agent-bom scan` runs these stages in order
([`cli/agents/scan_pipeline/`](../src/agent_bom/cli/agents/scan_pipeline/__init__.py)).
Each stage reads the scan options and passes its results forward on one state object.

| Stage | What it does | Where |
|---|---|---|
| Discover | Finds agents and their MCP servers from client configs, projects and running workloads | [`discovery/`](../src/agent_bom/discovery/__init__.py) (`discover_all`) |
| Inventory | Resolves each server's packages from lockfiles, manifests, images and SBOMs | [`parsers/`](../src/agent_bom/parsers/__init__.py) (`extract_packages`) |
| Match | Matches packages to advisories (OSV, a local DB, GHSA) | [`scanners/`](../src/agent_bom/scanners/__init__.py) |
| Enrich | Adds exploit likelihood (EPSS), known exploitation (KEV), CVSS and fixes | [`enrichment.py`](../src/agent_bom/enrichment.py) |
| Correlate | Builds one graph of agents, servers, tools, packages, credentials and findings | [`graph/builder.py`](../src/agent_bom/graph/builder.py), [`graph/container.py`](../src/agent_bom/graph/container.py) |
| Rank | Orders attack paths by the evidence on them | [`graph/attack_path_queue_rank.py`](../src/agent_bom/graph/attack_path_queue_rank.py) |
| Report | Writes JSON, SARIF, CycloneDX, SPDX, HTML or the console summary | [`output/`](../src/agent_bom/output/__init__.py) |
| Gate | Sets the exit code: findings, policy, or an incomplete scan | [`scan_pipeline/gates.py`](../src/agent_bom/cli/agents/scan_pipeline/gates.py) |

`agent-bom serve` stores the same results and serves them through a REST API
([`api/`](../src/agent_bom/api/server.py)) and a Next.js dashboard (`ui/`).

## What is optional

Everything else plugs into the same pipeline and graph. None of it is needed for
a local scan:

- **Extra sources:** cloud accounts (`cloud/`), Kubernetes (`kubernetes/`), identity providers (`identity/`), container images, IaC, cryptography (`cbom/`).
- **Runtime:** an MCP proxy and gateway that inspect tool calls inline (`runtime/`).
- **Hand-offs:** SIEM, ticketing and finding exports (`siem/`, `ticketing/`, `connectors/`).
- **Agent access:** an MCP server exposing agent-bom to other agents. It loads 8 tools by default; the full set is opt-in (`mcp_tools/`).

Each is installed as an extra (`pip install 'agent-bom[aws]'`, `[runtime]`, …) so
the default install stays small: 27 direct dependencies.

## Three design decisions

**1. Rank by evidence, not by score.** Attack paths come from several producers
whose risk scores sit on different scales. Sorting by score let a path with no
finding or credential outrank an agent reaching a known-exploited CVE through a
credential-bearing server. The queue now sorts by what is on the path first:
1. a finding reached from an agent or through a credential;
2. then any finding;
3. then exposure only;
4. then nothing.

The score breaks ties only within a tier
([`attack_path_queue_rank.py`](../src/agent_bom/graph/attack_path_queue_rank.py)).

**2. Zero findings is not "clean".** A scan can report zero findings for three
reasons: coverage gaps, a policy that suppressed findings, or a genuinely clean
inventory. Each gets its own verdict
([`scanners/clean_verdict.py`](../src/agent_bom/scanners/clean_verdict.py)).
An incomplete scan fails closed: if a requested collector failed or the local
vulnerability data is stale, the scan exits 1 and the report says which part is
missing ([exit codes](../site-docs/reference/exit-codes.md)).

**3. Read what is stored; don't rebuild the estate.** At 10^6 nodes, roll-up
drills took 59–80 s, because each drill loaded the whole snapshot. Drill
counts are now written per scope when a scan is stored, and pages read
covering indexes. Measured on a 10^6-node estate (SQLite):

| Read | Before | After |
|---|---|---|
| Roll-up drills | 59–80 s | 0.01–0.35 s |
| Cross-vendor attack-path page | 11.4 s | 0.1 s |

Every other graph read in that run answered within about 1.3 s. Separately, on
an estate of 500 agents with 22 retained scans, holding finding rows compressed
cut the API's memory after warm-up from 4.2 GiB to 2.9 GiB
([benchmarks](PERFORMANCE_BENCHMARKS.md)).

## Measure it yourself

```bash
pip install agent-bom
python scripts/bench/quick_bench.py          # about a minute: cold start, demo scan, 100k-node graph
python scripts/bench/quick_bench.py --nodes 1000000
```

On an Apple M-series laptop:
- CLI cold start: 0.3 s.
- Offline demo scan: 1.4 s and 116 MiB peak.
- 100k-node estate: builds in 1.2 s.
- Blast radius of a CVE in a widely shared package: under 1 ms at 100k nodes, 6 ms at 10^6.

These measure the in-process engine. Stored-API numbers are in
[PERFORMANCE_BENCHMARKS.md](PERFORMANCE_BENCHMARKS.md).

## Security model in one paragraph

Scanners only read: no writes to a scanned system and no agents installed.
Cloud accounts connect through a read-only role the scanner assumes
([CLOUD_CONNECT.md](CLOUD_CONNECT.md)). Secret values are
redacted before storage, and API endpoints require authentication by default
and scope every query by tenant. The threat model is in
[THREAT_MODEL.md](THREAT_MODEL.md) and the permissions each collector needs are
in [PERMISSIONS.md](PERMISSIONS.md).
