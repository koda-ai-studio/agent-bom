# Threat Model

This document describes the source-level trust boundaries and residual risks of
agent-bom. It complements [SECURITY.md](../SECURITY.md),
[Permissions](PERMISSIONS.md), and [Runtime failure modes](RUNTIME_FAIL_MODES.md).
It does not certify a deployment or establish that a finding is exploitable.

## Deployment and actors

The customer controls the host, identity provider, credentials, databases,
network policy, TLS termination, and independent evidence retention. A local
CLI scan, self-hosted API, MCP server, proxy, and gateway have different
privileges; enabling one does not grant permission to use the others.

Threat actors include malicious packages or registries, compromised MCP
servers, poisoned repositories and skill files, callers attempting to cross
tenant boundaries, and attackers controlling external metadata or model files.
An attacker who controls the scanner process, its signing key, and its evidence
store can defeat that local evidence boundary.

## Trust boundaries

| Input or capability | Boundary and control | Remaining uncertainty |
|---|---|---|
| Local repositories, configs, SBOMs, model files and archives | Treat contents as untrusted. Parse as data; bound reads, decompression and traversal. MCP paths are confined to home or explicit operator workspace roots. Helm charts with symlinks are refused before rendering or textual fallback. | Files can change during a scan. Static checks do not establish runtime behavior. Use an immutable input snapshot when concurrent filesystem mutation is a concern. |
| Advisory and package APIs | Normalize identities and preserve source, freshness, aliases and match evidence. | Stale feeds, unsupported ecosystems and missing inventory limit conclusions. Empty results do not establish clean posture. |
| Remote repository clone | Monitor file count and bytes during cloning, including `.git`; kill the clone process group on limit or timeout. Refuse symlinks before invoking any local parser. | Periodic measurement can overshoot between checks. Use a filesystem quota and isolated scan worker for a strict disk ceiling. |
| Serverless deployment ZIP | Stream downloads within 64 MiB; reject more than 10,000 members, members over 8 MiB, total expanded size over 256 MiB, or expansion over 100:1 before reading metadata. AWS function/layer, Azure and GCS failures report incomplete package coverage. | These per-archive limits are conservative and can reject legitimate large deployments. Concurrent scans still need worker admission and memory limits. |
| KEV catalog on the control plane | The CISA catalog can set and clear each tenant's KEV verdict, so it is read only from local copies downloaded over the validated HTTPS feed path. It is ignored unless synced within 7 days, complete against its declared count and at least 1,000 entries; a feed shrinking by more than 10% cannot remove entries. Any failure keeps existing flags. Writes are per tenant row and add no CVE to a tenant. | Whoever can write the state directory or vulnerability database can change KEV verdicts for every tenant on that replica. CISA is trusted for its catalog's content. |
| Container registry | Digest-checked manifests/blobs, bounded downloads, registry egress policy and credential handling. | A valid digest proves content identity, not publisher trust or absence of malicious behavior. |
| Docker daemon | Explicit image scanning may inspect/save a local image; automatic local-first selection can prefer a short reference already in the daemon. | The daemon socket is privileged. A local RepoDigest does not prove registry publication. |
| Cloud inventory | Ordinary discovery uses read-only provider permissions. Server connections and queries are tenant scoped. | An SDK response can be incomplete or denied. Connector availability is not proof that every service or account was assessed. |
| Kubernetes posture | MCP posture/workload tools require per-call `live=true` and the server live-introspection policy. | A refused collection is `not_collected`; it is not a successful empty scan. Kubernetes read permissions remain privileged. |
| API callers | Authentication, tenant context, role and route policy, request limits, CSRF/session checks and Host validation. Managed API keys are re-read and re-checked for revocation, expiry and rotation on every request; a bounded in-process cache of recent successful matches (HMACs only) skips repeat scrypt work ([`RUNTIME_FAIL_MODES.md`](RUNTIME_FAIL_MODES.md#managed-api-key-verification-cache)). | The customer must configure its IdP, TLS and proxy trust boundary correctly. An authorized administrator can perform documented destructive actions. A process that can read its own memory can test presented keys against the cache secret while it runs. |
| SAML HTTP-POST form at the ACS URL | Anonymous and cross-site by design, so this one public route has no session or CSRF check. It reads at most 1 MiB, refuses repeated or malformed controls, and shares the session attempt limit. Each response must pass signature validation, redeem a server-issued one-time RelayState and pass the replay check before a session starts. The post is bound to the browser that started the login at `/v1/auth/saml/start`: a short-lived host-only cookie holds a keyed digest of the RelayState and AuthnRequest id, and the signed `InResponseTo` must equal that id. The redirect target is fixed; RelayState never chooses it. The session is bound to a short-lived key, so revocation and expiry apply. | IdP-initiated form posts are deliberately refused. Two logins at once in one browser: only the newest can finish. |
| MCP callers and results | Strict arguments, path validation, explicit live/write gates, and untrusted-result notices. | JSON, notices, sanitization and injection heuristics do not make model consumption safe by themselves. |
| MCP `scan` `project_path` (filesystem) | The server reads a caller-supplied directory statically and read-only. The path must resolve, symlinks followed, to an existing directory inside the server user's home or a root listed in `AGENT_BOM_MCP_WORKSPACE_ROOTS` (absolute, non-root entries only); traversal, symlink escapes, files and missing paths are refused with `AGENTBOM_MCP_VALIDATION_INVALID_PATH`. | A caller with MCP access can enumerate any readable project under those roots. Keep the roots narrow and run the server as a low-privilege user; the sandbox bounds reads, not what the caller may ask about. |
| MCP live audit launcher | `mcp audit --live` and `mcp introspect` execute only commands whose basename is a recognized MCP launcher (version or shim suffixes such as `python3.13` tolerated). A path is accepted only when it is absolute and normalized, resolves (symlinks followed) to an existing regular, executable file whose resolved basename is also recognized, and neither the file nor the parent directory of the link or target is world-writable (sticky-bit directories such as `/tmp` included); relative paths, traversal segments, directories and writable files are refused, the server stays `security_blocked`, and a `launcher_rejected` coverage warning records the basename and failed check. | A recognized basename does not prove binary provenance: a user-writable `~/.venv/bin/python` is still the operator's own interpreter, and live introspection runs the configured server with the operator's privileges. The file checks run before the process starts, so a file swapped between check and launch by a user who can write it is not caught. Review configurations before `--allow-command-execution`. |
| MCP tool, resource and prompt descriptors | `scan --enforce`, `mcp audit --live`, `mcp introspect` and the runtime proxy share one rule set (`parsers/tool_poisoning_patterns.py`) for hidden instruction markup, concealment ("do not tell the user"), credential-file paths, exfiltration URLs, parameter smuggling, before/after-every-tool sequencing and natural-text base64 blobs. Rules run on the raw text and on de-obfuscated projections (zero-width removal, homoglyph and leetspeak folding, first decoded base64 run, at most 200 characters); every wildcard is bounded so matching stays linear. Each hit is a high finding tagged OWASP MCP03 / LLM01 and raises the introspected tool and server to at least high risk. | Detection is pattern-based: paraphrased, translated or multi-turn instructions and payloads in encodings other than base64 are missed, and benign descriptions that quote these phrases are flagged. A clean descriptor says nothing about what the tool does when called; pair with proxy enforcement and drift detection. |
| MCP session scan results (`result_id`) | `blast_radius`, `should_i_deploy` and `exposure_paths` answer from the caller's own stored `scan` result (explicit `result_id`, else the caller's newest) before persisted evidence, and label the answer `session_scan_result`. Results live in `mcp_scan_results` keyed by tenant plus a SHA-256 owner digest of the verified bearer token (stdio: the local OS user); every read filters on tenant, owner digest and expiry, an unknown, foreign or expired id is refused, and unauthenticated HTTP callers are denied. Results are capped at 128 MiB each and a per-tenant entry count. | A session result reflects the project the caller chose to scan, so a deploy answer built from it is only as trustworthy as that input; consumers should check `source`. Token rotation drops access to earlier results. The entry cap is per tenant, so heavy use by one caller in a tenant can evict another caller's results early (availability, not disclosure). |
| Report identifier redaction | Entropy-based redaction skips structural identifier keys (`exposure_path_id`, `package_purl`, `server_ref`, `bom_ref`, graph ids); credential-pattern and per-component sensitive-value checks still apply to every value, and credential-named keys are never exempt. | A low-entropy secret placed in an identifier-shaped field that matches no credential pattern is retained. Keep secrets out of package names, server names and paths. |
| Result push ingestion (`POST /v1/results/push`) | The CLI gzip-compresses pushes by default (`AGENT_BOM_PUSH_GZIP=0` disables it for receivers older than 2026-09-10). The control plane inflates in bounded steps of at most 64 KiB against a decoded budget of 192 MiB (`AGENT_BOM_API_RESULT_PUSH_MAX_BYTES`, clamped to 240 MiB so a stored result fits the PostgreSQL jsonb limit), refuses trailing or concatenated gzip members, and returns 413 once a body past 1 MiB decoded expands beyond 100:1, under the same read deadline and throughput floor as other bodies. Other routes keep the 10 MiB limit. Host validation, the IP rate limit and API-key authentication run before the body is buffered or inflated; tenant binding applies before the payload is stored. The body is validated, fingerprinted and fenced in worker threads; an idempotency key another request is committing answers 202 with `Retry-After` instead of waiting, and claims never block on another key's commit lock (SQLite try-lock, Postgres `SKIP LOCKED`). With `Prefer: respond-async` the report is written once as a pending job and graph persistence runs on a queue worker under the job's tenant; the job id is derived from tenant, source, key and body hash, so a retry cannot create a second job and a key reused with a different body is refused with 409. | Each in-flight push can hold up to the decoded budget in memory, so concurrent large pushes need worker memory limits and ingress rate limiting; with authentication explicitly disabled any reachable client can use that budget. The ratio cap is a heuristic: an unusually repetitive genuine report can be refused, and a body that stays under 100:1 is bounded only by the byte budget. An asynchronous push that a single-node worker loses on restart stays `pending` until the client retries its key; on Postgres the dispatch lease returns it to the queue. |
| Exec read prewarm | After an authenticated push commits, or after the demo seed, the API queues one background warm-up of four read routes (posture counts, compliance summary, fix-first view, executive brief) for that push's tenant only. The routes are called in-process with a synthetic request bound to that tenant (`auth_method=prewarm`) and fill the same tenant-keyed response cache; nothing is returned to a caller. One worker thread per process, at most one pending warm-up per tenant, failures are logged and skipped, `AGENT_BOM_EXEC_PREWARM=0` disables it. | The warm-up bypasses the HTTP auth dependency by design, so any future route added to `EXEC_READS` must derive its scope only from `request.state.tenant_id`. The queue is per process: other workers or replicas still rebuild on their first read, and the extra reads add database load right after each push. |
| Graph planner statistics on Postgres | The app role stays DML-only and cannot `ANALYZE`. Migration `20261114_01` grants it `EXECUTE` on one function, `public.abom_analyze_graph_tables()`: `SECURITY DEFINER`, owned by the migration role, `search_path` pinned to `pg_catalog, pg_temp`, no arguments and no dynamic SQL, analyzing exactly `graph_nodes` and `graph_edges`. `EXECUTE` is revoked from `PUBLIC`. A transaction-scoped advisory lock and a 60-second per-table cool-down make extra calls no-ops. The API calls it after a save of 20,000 rows or more; a failure is logged by error type and never fails the committed save. | Statistics are computed across every tenant's rows, as autovacuum already does; PostgreSQL hides `pg_stats` for row-security tables from roles subject to RLS, so the app role cannot read them. A caller holding the app role can still trigger at most two `ANALYZE` runs a minute; that load is bounded, not zero. |
| Stored graph read indexes | Each snapshot write also stores its large-scope drill roll-ups, the top-level roll-up and scope-finding rows (`graph_drill_scopes`, `graph_drill_children`, `graph_drill_finding_ids`, `graph_drill_findings`, `graph_drill_contributions`, migration `20261129_01`). Rows are keyed by tenant and snapshot, written in the snapshot's own transaction and removed with it on rewrite, retention, snapshot delete and tenant delete. On Postgres every table forces row-level security with the standard tenant isolation policy; the app role holds DML only. Answers are computed without finding suppressions, so a read whose tenant suppresses a finding inside the scope, or any filtered read, takes the load path. Reads are pinned to the snapshot generation like every graph read. | A stored answer reflects the snapshot as written; it is never refreshed in place. Snapshots written before the migration have no rows and keep the load path. |
| Local caches and analytics mirror retention | Current-estate projection files under `<state dir>/current-estate-cache` are swept on store construction: the newest 8 by last use stay, older ones go after `AGENT_BOM_CURRENT_ESTATE_CACHE_MAX_AGE_DAYS` (14), and a projection held by a live store in any process is never removed: each store keeps a shared lock on `<file>.lease` and the sweep deletes only under an exclusive lock on it. `agent-bom db prune` uses the same rule, previews by default and deletes only with `--yes`; it touches only `*.db` files and the `-wal`, `-shm`, `.lease`, `.lock` and `.epoch` files named after them in that directory. The local scan mirror drops whole runs older than `AGENT_BOM_ANALYTICS_MAX_RUN_AGE_DAYS` (90) or beyond `AGENT_BOM_ANALYTICS_MAX_BYTES` (2 GiB live) and always keeps the newest run. | Projections are rebuildable caches. A process from a release before these locks holds none, so its file can still be removed until it restarts; a filesystem without advisory locks is never swept and the cache there is unbounded. Mirror retention discards local scan history; keep reports or a configured database if older runs are evidence. Neither sweep applies to Postgres or ClickHouse tables. |
| Release and registry automation | Workflows declare `permissions: {}` at the top and grant per job. The weekly MCP registry sync holds `contents: write`, `pull-requests: write` and `issues: write`: it signs its commit, force-updates one fixed branch with lease, and, when Actions may not open the pull request, creates or updates a single tracking issue with the diffstat and manual command and then fails. Issue text is built from counts and repository metadata, not from fetched registry content. | `issues: write` lets a compromised step in that job create or edit issues. Registry data from the official registry, npm and PyPI is untrusted and reaches `main` only through a reviewed pull request. |
| Proxy, gateway and Shield | Policy enforcement applies to traffic routed through configured enforcement points; decisions and audit receipts record that scope. | Direct SDK/cloud-console calls and bypassed traffic remain outside enforcement. |
| Gateway and posture audit outboxes | Durable per-tenant, per-destination queues (`gateway_audit_outbox` on Postgres, `posture_webhook_outbox` on SQLite) persist sanitized events before delivery. Rows are tenant-bound with RLS, admission is capped by bytes and row count, and delivery claims hold a database-clock lease; an acknowledgement deletes only rows that still carry the claimant's unexpired lease token (fenced), so a stale worker cannot drop work it no longer owns. Delivery is at least once. | The outbox is a second copy of audit evidence inside the database boundary: a database administrator can read, delete or replay it, and the receiving ledger must deduplicate event IDs. Lease expiry depends on the database clock, not the worker's. |
| Database and export destinations | Tenant-aware stores, configured encryption, redaction and authenticated delivery. | Database administrators and downstream retention/access policies remain part of the customer's trust boundary. |

## Managed-agent behaviour profiles

A gateway `observed_request` edge records a policy decision, including a denial.
It cannot establish execution or downstream access. Reconcile it with independent
upstream logs before attributing an action to an identity.

| Threat | Control and residual risk |
|---|---|
| Spoofing | The gateway requires a resolved profile, identity and issuer before recording a tool call. Traffic outside the gateway leaves no observation here. |
| Tampering | The store validates the profile schema and scope before folding observations. A database administrator can still replace or delete records. |
| Repudiation | Retries update first and last seen times. A repeat of a known observation is written only when last seen moves by 60 seconds or more, so the stored last seen can trail the newest call by up to a minute. The profile cannot establish the number or order of individual calls. |
| Information disclosure | The gateway omits arguments, headers, query strings and credential values. Treat recorded origins, tool names and credential references as sensitive metadata. |
| Denial of service | Each profile retains up to 512 observation records and 512 alerts. Check truncation and pagination separately. A storage failure produces an audit event and blocks the request in enforce mode. Warn mode leaves the policy decision unchanged. |
| Elevation of privilege | The read route requires authenticated read permission and resolves the identity in the request tenant. Tenant, identity and issuer scope the profile. An alert grants no access. |

See [managed identity bindings](AGENT_IDENTITY_BINDINGS.md) and the regression
tests in `tests/api/test_behaviour_profiles.py`, `tests/test_behaviour_profiles.py`
and `tests/api/test_behaviour_profile_gateway.py`.

## Collection scope and finding evidence

Ollama collection binds inventory to the selected endpoint. Failure of an
explicit endpoint does not substitute local manifests; implicit local fallback
is labelled as manifest inventory, not confirmed serving state. Missing AISVS
exposure evidence remains unknown. See `src/agent_bom/cloud/ollama.py`,
`tests/cloud/test_cloud_ollama.py` and `tests/test_aisvs_benchmark.py`.

Distribution-ambiguous package matches remain possibly affected until matching
distribution evidence resolves them. Missing scores and stale catalog evidence
remain visible in reports; neither proves absence of risk. See
`tests/test_scan_distro_cpe_possibly_affected.py` and
`tests/test_html_finding_details.py`. HTML pagination bounds visible rows, while
the full report remains in memory; it is not a total-memory limit.

IaC exceptions (inline markers, ignore-file entries, policy `allow` rules and
approved tenant exceptions) require a reason and never delete evidence: accepted
findings stay in JSON, SARIF and HTML with their source, origin, owner and
expiry, and leave only the gates. Expired or malformed exceptions are not
applied. Inline markers and ignore files are controlled by whoever can commit to
the scanned repository; a policy `block` rule with `"waivable": false` rejects
them, and only a tenant exception approved by a second admin can waive it.
Repository scans through the API and the MCP `scan` tool apply inline markers
and the bound tenant's approved exceptions only. See `site-docs/features/iac-exceptions-policy.md`,
`tests/test_iac_exceptions.py`, `tests/test_iac_policy.py` and
`tests/api/test_iac_tenant_exceptions.py`.

## Image evidence and signature verification

Registry discovery distinguishes `unsigned`, `present-unverified`, `verified`,
`invalid`, and `unknown`. Failed registry discovery is incomplete evidence, not
proof of an unsigned image. Local archives retain unknown signature status
unless verification evidence is available; the signature-required policy must
not accept unknown as verified.

Key-based verification binds the signature to the scanned digest. Keyless
Sigstore bundle verification requires the exact expected issuer and identity,
a matching subject digest, certificate verification, and transparency-log
verification using offline trust material. The Sigstore extra is optional;
missing verifier support fails the requested verification. Trust refresh is a
separate explicit operation. See [Image security](IMAGE_SECURITY.md) and
`tests/test_image_keyless_verification.py`.

Image layers can retain secrets even after a later whiteout removes the file.
The report distinguishes historical layer presence from the final filesystem.
Model inspection never loads a pickle as executable Python. Namespace `.pth`
startup files are distinguished from model checkpoints by bounded syntax
classification; that distinction does not claim startup code is safe to run.
Source PII matching distinguishes arithmetic from personal fields. Known
CPython documentation samples require an exact complete docstring hash and
expected source owner; changed samples and executable assignments remain
scannable. These are detection heuristics, not comprehensive DLP.

## Opt-in workload disk side-scans

Side-scans create snapshots/clones, attach temporary disks, read their contents,
and clean up those temporary resources. They require separate lifecycle
permissions. REST, MCP, and scheduled runs must bind the target to a tenant-owned
connection and an exact operator grant. Credential construction rechecks this
binding and does not fall back to ambient credentials. Ordinary GCP discovery
keeps read-only scopes; lifecycle scopes belong only to the authorized path.

Azure/GCP cleanup uses the durable execution ledger, versioned state claims,
fresh provider identity/ownership checks, and dependency order: detach before
deleting the clone, then delete the snapshot. Provider mutation uncertainty is
persisted before dispatch and retained when readback fails. Active workers,
conflicting ownership, timeouts, unmount failure and uncertain mutations prevent
automatic cleanup from claiming completion. Resources needing reconciliation
remain visible; matching tags alone do not authorize a provider-wide sweep.

AWS in-process cleanup stops after unmount, detach, wait, or deletion failure
and does not force detach. Automatic AWS crash recovery has no durable ownership
ledger and is disabled; operator reconciliation is required. These safety
contracts have fixture/SDK-fake regression coverage. They do not constitute a
live credentialed provider qualification. See [Cloud connect](CLOUD_CONNECT.md),
`tests/cloud/test_side_scan_cleanup_authority.py`, and
`tests/api/test_side_scan_connection_grants.py`.

## Anonymous public MCP tier

Off by default; enabled only by `--public-readonly` /
`AGENT_BOM_MCP_PUBLIC_READONLY=1` on Streamable HTTP. Assets: the server host's
files, configs and scan store; tenant and operator data; the bearer-protected
tool catalog; upstream advisory/registry quotas; process availability. Actor:
any internet client with no credential, able to send arbitrary JSON-RPC,
headers (including `X-Forwarded-For`) and rotating source addresses. Trust
boundary: the `/mcp` request without an `Authorization` header. Design and
tests: [MCP server](MCP_SERVER.md#public-read-only-tier),
`src/agent_bom/mcp_tools/public_tier.py`, `tests/test_mcp_public_readonly_tier.py`,
`tests/test_deployment_probe.py`.

| STRIDE | Attack | Mitigation | Regression test | Residual risk |
|---|---|---|---|---|
| Spoofing | Present a forged or expired token, or guess the internal anonymous credential, to reach full tools. | Any `Authorization` header takes the unchanged bearer path (no downgrade). The anonymous credential is 256 random bits per process, added only by the gate and never sent to clients. | `test_invalid_bearer_token_is_not_downgraded_to_anonymous`, `test_public_tier_without_bearer_token_still_refuses_other_tools` | None beyond the bearer path's own. |
| Tampering | Use an anonymous call to write tenant data, scan state or audit records. | Allowlisted tools are lookups with no store writes; write tools stay operator-token gated; everything else is refused. | `test_anonymous_non_allowlisted_tool_is_401`, `test_new_tools_default_to_auth_required` | Lookups still refresh agent-bom's own advisory caches, which hold public data. |
| Repudiation | Abuse anonymously without attribution. | Calls are recorded with caller `public-anon:<client address>` in the bounded request trace and logs. | `test_anonymous_rate_limit_is_per_caller_and_enforced` (caller keying) | Addresses are not identities; behind an unconfigured proxy every anonymous caller shares one label. |
| Information disclosure | Read host files, history, saved scans, operator advisories, metrics or resources; make the server fetch an internal URL (SSRF). | Default-deny allowlist (`check`, `intel_lookup`, `registry_lookup`) reviewed by implementation; argument sets pinned so a path/URL/host argument forces re-review; OS-ecosystem checks (host distro/package DB) refused; `intel_lookup` skips operator data for anonymous callers; resources, prompts and completions refused; registry fetches go to fixed origins with URL-encoded names. | `test_allowlisted_tool_schemas_take_no_host_or_url_arguments`, `test_anonymous_os_package_check_is_refused`, `test_anonymous_intel_lookup_skips_operator_advisory_data`, `test_anonymous_non_tool_methods_are_refused` | Responses reveal the server's advisory-data freshness and agent-bom version, both already public. |
| Denial of service | Flood lookups, rotate addresses, send large bodies, or spoof `X-Forwarded-For` to reset budgets. | 16 KiB body cap (413), 256-character arguments, per-client and aggregate anonymous budgets on top of the existing per-caller, global and concurrency limits; the client address is taken from the right of `X-Forwarded-For` only for declared trusted hops. | `test_anonymous_oversized_body_is_413`, `test_anonymous_overlong_argument_is_refused`, `test_spoofed_forwarded_prefix_does_not_reset_the_bucket`, `test_aggregate_anonymous_budget_caps_rotating_callers` | Budgets are per process, so replicas multiply them; upstream OSV/registry quotas are shared with authenticated callers; volumetric attacks need edge rate limiting. |
| Elevation of privilege | Call a non-allowlisted tool, a tool added later, or batch one in with an allowed call. | ASGI gate answers HTTP 401 for any anonymous `tools/call` outside the allowlist, including inside a batch; the MCP middleware independently refuses the same and filters `tools/list`; new tools are auth-required until reviewed. Startup refuses the tier with MCP OAuth and over SSE. | `test_anonymous_batch_with_non_allowlisted_call_is_401`, `test_public_tier_rejects_oauth_combination`, `test_cli_public_readonly_requires_streamable_http`, `test_public_readonly_probe_requires_http_401_not_a_jsonrpc_error` | The allowlist is a reviewed code constant; a mistaken addition is caught only by its argument-set test and review. |

Prompt injection: advisory summaries returned anonymously are third-party text
and carry the server's untrusted-data instructions, the same as authenticated
results; the tier adds no agent instruction surface.

### Dedicated public lookup deployment

`deploy/docker/Dockerfile.public-mcp` runs the tier with `--profile public` on its own
hostname, for the OpenAI MCP listing. Changes to the table above, for that deployment:

| STRIDE | Change | Regression test |
|---|---|---|
| Spoofing | No full-access credential exists, so there is nothing to forge; OAuth is refused at startup; the domain-verification route proves only control of the host and grants nothing. | `test_edition_refuses_oauth`, `test_challenge_route_needs_no_credential_on_a_bearer_server` |
| Tampering | The challenge token comes only from `AGENT_BOM_OPENAI_APPS_CHALLENGE`; the response never varies with the request and is not cached. | `test_challenge_serves_exact_token_as_plain_text` |
| Repudiation | Unchanged. On Railway the edge sets `X-Forwarded-For`; the owner checklist verifies the hop count with spoofed headers before listing. | `test_spoofed_forwarded_prefix_does_not_reset_the_bucket` |
| Information disclosure | Only `check` and `intel_lookup` are registered, so no other tool, prompt or resource exists to reach; the card, `/` and `/health` list only those. A malformed token is logged by variable name, never value. | `test_edition_registers_only_lookup_tools`, `test_server_card_advertises_no_credential_and_only_lookups`, `test_malformed_challenge_is_logged_without_its_value` |
| Denial of service | Unchanged limits; one replica keeps the budgets exact. Start-up downloads about 250 MB of public advisory archives before serving; a failed sync still starts the server, and `intel_lookup` then reports an unsynced database. | `test_miss_on_empty_database_is_flagged_unsynced` |
| Elevation of privilege | The image fixes the flags in `CMD`, so a mistyped variable cannot widen the catalog; the root `railway.json` cannot apply to a new Railway service. | `test_public_edition_dockerfile_runs_only_the_public_command` |

Residual risk: the hosting platform's request logs hold client addresses under its own
retention; the published privacy notice must say so before listing.

## Remote MCP with an external OAuth issuer

Off unless issuer, audience, JWKS, subjects and introspection settings are all set,
with an explicit deployment tenant. The issuer owns login, consent and renewal; the
server only verifies tokens. Design and tests: [MCP OAuth](MCP_OAUTH.md),
`src/agent_bom/mcp_tools/oauth.py`, `tests/test_mcp_external_oauth.py`.

| STRIDE | Attack scenario | Mitigation | Residual risk |
|---|---|---|---|
| Spoofing | A forged or foreign token, or `alg` downgrade | RS256 or ES256 only; `iss`, `aud`, `sub`, `iat`, `exp` and `tenant_id` required; subjects are an explicit allowlist with no wildcard; JWKS and introspection must share the issuer's origin | A compromised issuer can mint accepted tokens |
| Tampering | A client changes tenant or tool arguments | A signed tenant claim must equal the deployment tenant, and that tenant is used for reads | Tool arguments remain untrusted input |
| Repudiation | Actions cannot be tied to a person | Client identity is derived from tenant and subject | Issuer logs are outside this project's control |
| Information disclosure | A token reaches another tenant's data, or leaks into logs | One deployment tenant; auth failures log no token or remote error | A subject allowlisted in error sees that tenant |
| Denial of service | Bad tokens force key fetches | JWKS refresh is rate limited | Introspection on each request depends on the issuer |
| Elevation of privilege | A read-only token reaches scans or session history | `scan` and `agent_activity` are excluded from the OAuth catalog | Revocation depends on live introspection |

Any verification or introspection failure rejects the request.

## Remote proxy over Streamable HTTP

`agent-bom proxy --url` relays a local MCP client to one remote MCP endpoint
through the policy and inspection engine. The remote server and everything it
returns are untrusted. Code: `src/agent_bom/runtime/proxy_upstream.py`, which
reuses `forward_jsonrpc_http` and `sse_messages`; tests:
`tests/test_proxy_streamable_http.py`. Fail modes:
[Runtime failure modes](RUNTIME_FAIL_MODES.md#remote-proxy-upstream).

| STRIDE | Attack scenario | Mitigation | Residual risk |
|---|---|---|---|
| Spoofing | The server or a client tries to make the proxy join another session | Only the `Mcp-Session-Id` returned on `initialize` is kept; caller-supplied session headers are always dropped and stdin has no header channel | The proxy cannot tell whether the server's session id is guessable |
| Tampering | A server injects headers through a crafted session id | The id must be 1-512 visible ASCII characters, otherwise the handshake fails | None known |
| Repudiation | Calls through the remote proxy are not attributable | The audit log and policy gates are the same as before the transport change | Upstream server logs are outside this project's control |
| Information disclosure | Response bodies or the session id reach logs or client errors | Client errors carry fixed reasons only; the session id and bodies are never logged; no credentials are forwarded | Tool results still reach the client after inspection, as before |
| Denial of service | Oversized, endless or never-finishing SSE streams | 2 MiB per response, 1 MiB per event, 256 events, 60-second deadline, 30-second read timeout | A slow server can still hold one request for up to 60 seconds |
| Elevation of privilege | A stream answer bypasses inspection | SSE answers are reduced to the correlated response before the same response scanning as JSON; server-initiated requests in a stream are rejected, not relayed | `--compat-endpoints` keeps the older endpoints and their unbounded JSON reads |

## Install guard plugin hook

`agent-bom-guard` adds one `PreToolUse` hook on Bash. The command text is untrusted
and is parsed, never executed. With `osv_lookup` on, the default, the name, ecosystem
and pinned version of each named package go to `api.osv.dev`; it sends no command text,
paths or credentials and stores nothing. Tests: `tests/test_agent_bom_guard.py`.

**The hook fails open.** An internal failure or unreachable lookup exits 0 and the
command runs, so it never blocks work on its own defect. It is a safety net against known
malicious and look-alike packages, not an enforcement boundary. A shell construct the
parser cannot read, or a package not yet reported, passes.

## API and browser exposure

Non-loopback API binds require configured authentication unless an operator
explicitly overrides it. Tenant, role and write-scope checks apply to protected
routes. Viewer access is read-only; deletion and administration use elevated
route policies. Cookie sessions also require CSRF/origin checks for unsafe
methods. Host allowlists constrain browser-to-localhost/DNS-rebinding exposure;
non-loopback deployments should explicitly set their permitted hostnames.

Credentials held by the API process itself, rather than a tenant's stored
connection, are a separate trust level: a cloud role or profile, `SNOWFLAKE_*`,
a Kubernetes service account or kubeconfig, SaaS connector tokens, Okta/Entra
tokens, `HF_TOKEN` and the Ollama host. Each surface that spends them is off by
default behind its own operator flag (`AGENT_BOM_CLOUD_CIS_BENCHMARK`,
`AGENT_BOM_SNOWFLAKE_GOVERNANCE`, `AGENT_BOM_API_K8S_SCANS`,
`AGENT_BOM_API_CONNECTOR_SCANS`, `AGENT_BOM_API_MODEL_HUB_CREDENTIALS`, the
per-provider inventory and IdP discovery flags) and requires the admin-only
`cloud_ambient` permission, an admin-only route, or an explicit caller check.
Callers may choose only operator-listed kubeconfig contexts
(`AGENT_BOM_API_K8S_CONTEXTS`). `AGENT_BOM_AMBIENT_CREDENTIALS_TENANT` binds
all of them to one tenant on a multi-tenant control plane. Queued and
scheduled scans recheck the flags before discovery. Server-side image scans
never use ambient registry credentials. Failures return fixed text. A guard
test keeps new route and scan code that reaches such credentials behind these
checks.

Swagger UI and ReDoc use version-pinned external assets with subresource
integrity and fresh script nonces. Inline styles remain permitted for rendering.
`AGENT_BOM_DISABLE_DOCS=1` removes `/docs`, `/redoc`, and `/openapi.json`.
Configured webhook, ticketing and export paths have separate network and secret
boundaries; consult their operator runbooks rather than assuming every output
sink uses identical egress controls.

## Queue acknowledgement and evidence retention

AWS SQS and Azure Storage Queue event consumers use receive/delete permissions
on a configured queue. Successful dispatch is acknowledged; dispatch failure
leaves the message available for redelivery. Malformed and foreign-account
messages are discarded with counters, without retaining their original body.
Use dedicated per-connection queues and independently retained source events
for investigation or replay. A queue acknowledgement is a cloud mutation and is
not part of a read-only inventory claim. See [Permissions](PERMISSIONS.md).

The gateway and posture outboxes apply the same rule inward: a worker
acknowledges only the rows its own unexpired lease covers, an expired lease
makes the rows claimable again, and an acknowledgement reports whether every
claimed row was removed, so a caller cannot mistake a lost lease for a
completed delivery.

Audit hash chains and configured HMACs detect changes relative to a trusted
checkpoint/key. They cannot prove completeness against someone who can delete
or rewrite both the evidence and its checkpoint/key. Response signing is an
optional configured proxy capability; not every JSON-RPC message is signed.
Independent collector/provider records and externally retained checkpoints are
needed for stronger integrity claims. Missing events, truncation or a broken
chain indicate missing/unverifiable evidence, not proven malicious intent.

## Finding lifecycle evidence

Pushed reports decide when a finding resolves and whether its asset counts as
deleted. Assets: the accuracy of open counts and the tenant's durable finding
history. Actor: a holder of a tenant's push credential, or a compromised collector.
Trust boundary: `POST /v1/results/push`, whose report content the producer controls.
Design and tests: [Finding lifecycle](FINDING_LIFECYCLE.md),
`src/agent_bom/evidence/asset_coverage.py`, `tests/api/test_finding_durable_lifecycle.py`.

| STRIDE | Attack | Mitigation | Regression test | Residual risk |
|---|---|---|---|---|
| Spoofing | Push another tenant's scope or another source's id to resolve its findings. | State is keyed by authenticated tenant, then scope and source; RLS is forced on the tables. | `test_another_tenants_inventory_cannot_delete_this_tenants_asset`, `test_another_sources_inventory_cannot_delete_this_sources_asset` | `source_id` is not bound to a credential, so a push key can claim any source inside its own tenant. |
| Tampering | Fake a complete inventory to resolve findings as `asset_deleted`; claim `complete` over a permission error; send a future report time to outrank later scans. | The server recomputes outcome from the inventory; a missing permission, warning or failed region voids it. Coverage needs the exact account, region and service. Report times beyond a day of skew fall back to the stored time. | `test_forged_complete_outcome_cannot_hide_a_permission_error`, `test_nothing_short_of_complete_coverage_touches_the_finding`, `test_future_dated_report_cannot_freeze_later_scans` | A push credential can still send a consistent, false, fully complete inventory. That resolves findings only in that tenant, source and scope, and the next real scan reopens them with the original `first_seen`. |
| Repudiation | Deny the push that resolved a finding. | Every push is audited on admission; the scan ledger records each job and its evidence time. | `test_duplicate_delivery_of_one_job_counts_once` | Reads do not name the resolving job. |
| Information disclosure | Read a scope hash, an asset identifier or another tenant's history from a response or the table. | Scope and asset keys are one-way hashes and are never serialized; stored rows pass the same redaction as hub rows; every index and query leads with the tenant. | `test_project_identity_is_stable_and_never_exposes_the_scope`, `test_project_identity_does_not_join_tenants` | The table keeps redacted finding rows until tenant deletion, past scan retention. |
| Denial of service | Flood unique findings or unscoped pushes to grow the table; hold a scope lock. | Pushes are authenticated and quota-bound; unscoped pushes share one track per source; the lock covers one scope for one transaction. | `test_concurrent_scans_of_one_scope_converge` | Distinct finding ids still add rows, with no per-tenant cap on this table. |
| Elevation of privilege | Use a backfill or purge to reach another tenant. | Sessions bind the named tenant before any statement; the backfill replays only that tenant's jobs. | `test_tenant_data_deletion_removes_durable_history`, `test_backfill_recovers_dates_from_retained_scans` | None known. |

## AI advice and model-derived text

AI triage and graph explanation are off until an operator turns them on. Their
output is advice stored beside scanner evidence; no gate, severity, status, count
or graph edge reads it. The controls below are tested in
`tests/test_ai_triage_flow.py`, `tests/test_ai_triage_guard.py`,
`tests/test_ai_graph_explain.py`, `tests/test_ai_policy.py`,
`tests/api/test_ai_triage_api.py` and `tests/test_postgres_ai_assessments.py`.

| STRIDE | Threat | Control | Residual risk |
|---|---|---|---|
| Spoofing | A caller invokes a model under another identity, or picks a provider | `POST /v1/graph/explain` needs an authenticated analyst. The request body has no model field; the operator sets `AGENT_BOM_AI_CONTROL_PLANE_MODEL`. Non-loopback endpoints need `AGENT_BOM_AI_ALLOW_REMOTE=1`. | An operator's own endpoint choice is trusted. |
| Tampering, prompt injection | Hostile titles, descriptions, package names, asset names or node labels steer a verdict | Every field is bounded, stripped of format characters, and JSON inside delimiters it cannot close. Refs replace real IDs. Text recognized as instruction-like is withheld from the prompt, the finding gets `needs_review` whatever the model says, and its rationale is replaced. | Detection is a pattern match. Paraphrased attacks can pass it, and small models obey some of them. See the published injection results in `AI_ENRICHMENT.md`. An attack can still lower a non-protected finding's priority in a reader's mind; it cannot change the finding. |
| Tampering, evidence poisoning | A model invents graph facts, or dismisses a finding that matters | The model only selects recorded edges and nodes and picks a claim type; the server writes each sentence from the record, so direction and reachability come from the graph. A model's optional note is shown apart from the facts and dropped if it states a relationship, names a graph element or gives an instruction. KEV, malicious-package and reachable-critical findings cannot be dismissed, at parse time, in the schema, and again on every read. | A model can choose an unhelpful selection, and a real label may still be misleading. Coverage is scored in `AI_ENRICHMENT.md`. |
| Tampering, tool misuse | Model output triggers an action | The model has no tools. Output is validated data rendered as text, never as HTML or a link target. The CLI prints it with markup off; CSV cells are formula-escaped. | None known on these paths. |
| Repudiation | Nobody can tell which model said what | Each call writes `ai.call` to the tamper-evident audit chain from the API: tenant, actor, task, provider, model, digest, prompt and response hashes, tokens, latency, outcome, and guard decision. If that write fails, the output is discarded. The CLI writes the same fields to a hash-chained local log. Assessments carry prompt version, dataset version and model digest. | The CLI's local chain uses a key file beside the log unless `AGENT_BOM_AUDIT_HMAC_KEY` is set, so someone who can write both can rewrite history. It shows accidental edits and removals, not a determined local user. A non-Ollama provider reports no digest unless `AGENT_BOM_AI_MODEL_REVISION` is set. |
| Information disclosure | Secrets or another tenant's data reach a prompt, log, cache or reader | Allowlisted fields only, with redaction at the field and at the provider boundary. Raw evidence and node attributes are never sent. Prompt text is never logged. Tables enforce row-level security; cache keys carry the run, or tenant and snapshot for explanation. `ollama/*` never falls back to a remote provider. | Redaction covers recognizable secret shapes, not every sensitive string. Hosted providers receive the allowlisted text once opted in. |
| Denial of service | Model calls exhaust the host or stall a scan | Calls are bounded by count, per-call timeout, process concurrency and a whole-run deadline. Explain has a per-tenant rate and daily budget plus backpressure, and runs off the server loop. A scan continues past any AI failure. | A slow local model can use the whole run deadline. |
| Elevation of privilege | Advice is treated as a decision | Only the separate deterministic skill gate can act on AI output, and only with both explicit flags. `ai_assessment` feeds nothing else. | A person may over-trust a label; the UI states it is advice. |

LiteLLM has a security history, so it stays an optional extra with the floor and
exclusions in `pyproject.toml`, and the core install never imports it.

## Resource exhaustion and fail modes

Input limits cover compressed stored job/hub payloads, image blobs/layers,
model files, API requests and bounded result surfaces. Reaching a limit or losing
collection coverage must remain visible. Cypher export resolves node labels
with one lookup table instead of repeatedly scanning all nodes per edge.
These bounds do not make arbitrary inputs cost-free; operators still need
worker/resource quotas and appropriate retention.

Authentication, tenant binding, side-scan grants, signature-required policy,
and cleanup ownership checks fail closed. Collection errors preserve partial,
unknown or not-collected outcomes. Runtime observe/enforce policies and degraded
audit delivery have their own documented choices in
[Runtime failure modes](RUNTIME_FAIL_MODES.md).

## Scope limits and review

Agent-bom does not establish protection from unknown vulnerabilities, hidden
infrastructure, out-of-band actions, compromised administrator/IdP credentials,
all prompt injection, or model inference/privacy attacks. Configured access,
recorded relationships, observed execution, exploitability and impact are
separate claims. Verify remediation with a new scan of the same scope; a pin
change alone does not prove a running deployment was updated.

Review this model after security-boundary changes and before release.
Trust boundaries reviewed November 6, 2026, for the 0.114.0 release: AI advice and
graph explanation, durable finding history, remote MCP OAuth tenant binding, the install
guard hook, and leased push jobs (a request heartbeat lets a peer fail a job whose
replica died; `AGENT_BOM_API_SCAN_MAX_ATTEMPTS` ends a job that keeps losing workers).

Trust boundaries reviewed November 1, 2026, for the 0.113.0 release: MCP
descriptor poisoning detection, absolute-path launcher acceptance,
identifier-safe redaction, MCP session result scoping, gzip push budgets, exec
read prewarm, local cache and mirror retention with `db prune`, and the
registry-sync tracking issue. This scoped review does not establish full
security review, publication or live provider qualification.


### Consolidated scan and demo evidence boundaries

- MCP exception lookup resolves the server-bound tenant; callers cannot choose
  another tenant's suppressions. Store failure preserves active findings and a
  warning (`tests/test_iac_exceptions_mcp.py`). Approval and expiry still apply.
- Embedded MCP credentials contribute names to exposure counts; output retains
  the existing value redaction. Identity fingerprints retain their previous
  environment-key basis (`tests/test_mcp_embedded_credentials.py`).
- Demo intelligence receipts are partial, explicitly synthetic fixtures. The
  seeder refuses operator database paths or existing non-demo evidence, and
  maintenance checks persisted jobs and snapshot freshness before skipping work
  (`tests/test_demo_maintenance_receipts.py`). These receipts do not establish
  live feed freshness or independent validation.
- Go checksum candidates carry unknown reachability and low confidence; a
  historical checksum cannot raise a declared direct requirement
  (`tests/test_go_sum_pre_117_supplement.py`).

## Authentication rejection boundary

| Threat | Control | Remaining boundary |
| --- | --- | --- |
| Trusted proxy admission without an audit record | A failed authentication audit append returns 503 with a five-second retry hint before the protected handler runs. The proxy cannot fall back to anonymous access. | An audit outage interrupts authenticated proxy reads and writes. An ambiguous commit can leave an authentication record without a dispatched request. Correlate with downstream evidence before inferring execution. |
| Spoofed forwarding headers | Authentication source resolution requires an allowlisted transport peer and declared proxy depth; owned launchers preserve the socket peer | A trusted proxy must replace/append forwarding headers correctly; direct ASGI operators must disable server-side header rewriting |
| Credential or tenant lockout targeting | Backoff keys contain only validated source addresses, never presented credentials or claimed tenants. Only a presented credential that failed verification counts, so expired sessions and missing credentials cannot be used to block a source | A shared NAT source or IPv6 /64 shares its temporary block; authentication already in flight may complete |
| Forged forwarding or audit stalls refusing others | Every `X-Forwarded-For` line is combined before trusted hops are counted. Receipts have their own bounded workers, and dead connections are retried without opening the outage breaker | Three consecutive real store errors still fail closed for everyone, and a receipt can be lost on process exit, with the loss counted |
| Distributed guessing | Replicas atomically update one source budget in the shared database; escalation returns a bounded `Retry-After` | Different sources have different allowances; this does not replace perimeter DDoS controls |
| Store failure bypass | Authentication admission fails closed with 503 on observed store failure; admission cache is bounded to one second/4,096 sources, and per-source work caps isolate overload | Health/static/preflight remain available; general read/write quotas are separate |
| Anonymous fallback abuse | Only explicitly enabled, credential-free requests to declared non-auth routes avoid the failed-auth state lookup; the principal resolver, route roles and general quotas still execute | Presented credentials, auth/SCIM routes and unclassified routes retain admission. Anonymous writes require the existing no-auth role grant; configuring credentials clamps fallback to viewer. Removing a credential never grants an authenticated identity or bypasses authorization. |
| Audit flooding or credential disclosure | Failure receipts carry source, status, and a purpose-separated HMAC-SHA256 fingerprint keyed by the audit signing key; per-source and deployment-wide sampling bounds writes | The reserved operator chain is inaccessible through tenant audit routes. Samples omit attempts and are not an independent collector; no raw key, cookie, JWT, or query string is stored. Logs alone cannot validate credential guesses; fingerprints change with audit-key rotation. |
| Stale credential authorization | Salted scrypt hashes and constant-time comparisons; cached KDF results require fresh durable records; expiry, rotation overlap, and revocation are checked on each verification | Operator configuration must be changed consistently across replicas; in-flight requests are not retroactively canceled |
| Missing tenant root | Postgres key creation locks and checks the tenant root before insertion; an absent root returns 409 | Tenant provisioning remains an explicit authorized operation; key issuance does not silently create tenants |
| Ephemeral audit key loss | Persisted key-identity diagnostics distinguish unavailable verification from an altered row | A database owner can alter that diagnostic metadata; use a stable externally managed signing key and independent retention for audit assurance |

## Scope finding disclosure

`GET /v1/graph/scope-findings` crosses the authenticated caller-to-tenant-store
boundary. It is read-only. Node aggregates also describe issues remaining after
other requested descendant scopes are disclosed. Full scope totals stay
unchanged. Exclusions use canonical issue keys and are applied before pagination.

| STRIDE | Threat and control | Residual risk |
|---|---|---|
| Spoofing | Existing API authentication and `_runtime._tenant(request)` bind reads to the caller's tenant; anonymous requests fail closed. | Explicitly configured unauthenticated deployments remain the operator's boundary. |
| Tampering | Snapshot generation and suppression revision are checked before and after reads. Stale revisions return 409; unpinned continuation returns 422. | Revision pins are consistency tokens, not signatures or credentials. |
| Repudiation | This GET cannot change findings or suppressions. Responses identify the snapshot and finding revision. | No independent signed read receipt; operators need access-log retention for reader attribution. |
| Information disclosure | Every store read uses the authenticated tenant. Exclusions must be descendants inside that same selected scope. Unknown scopes return 404; invalid exclusions return 422. | Authorized readers can enumerate their tenant's findings. |
| Denial of service | Page size is 1–100; identifiers are bounded; exclusions and requested aggregate scopes are capped at 25. `_GraphAdmissionRoute` reserves graph capacity before work. | Pagination bounds returned rows, not containment subtree size. Broad authorized reads still consume graph resources. |
| Elevation of privilege | Viewer access grants no mutation, suppression, credential retrieval or cross-tenant access. Exclusions never change the tenant. | Trusted-proxy or store compromise remains outside this route's protection. |

Regression coverage: `test_scope_disclosure_auth_tenants_and_revision_pinning`
in `tests/test_graph_scope_findings.py` exercises anonymous rejection, two tenants
with identical IDs, descendant exclusions and revision pinning. Its full-snapshot
fallback regression rejects unrelated scopes even when their nodes are loaded. The same module
checks canonical deduplication; `tests/api/test_graph_node_aggregates.py` checks
count reconciliation and missing scopes. Failures remain errors, never empty
clean results; see [scope failure modes](RUNTIME_FAIL_MODES.md#scope-finding-disclosure).

## Am I affected? (advisory or package lookup)

`GET /v1/affected`, the MCP tool `am_i_affected` and `agent-bom findings affected`
answer whether an advisory or package is present in the caller's estate. They cross
the authenticated caller-to-tenant-store boundary and are read-only. Findings match
exactly on advisory id or package name and version; reach is the latest graph
snapshot's recorded topology, not proof of exploitation. The findings queue's `fix`
filter (`available` / `none`) narrows rows already scoped to the caller's tenant.

| STRIDE | Threat and control | Residual risk |
|---|---|---|
| Spoofing | Existing API authentication binds the request to its tenant; anonymous requests fail closed. The MCP server's bound tenant overrides any `tenant_id` argument. | Explicitly configured unauthenticated deployments remain the operator's boundary. |
| Tampering | Read-only: no finding, suppression or graph state changes. Unknown query parameters (for example `tenant_id`) are rejected with 422. | None beyond the store's own integrity. |
| Repudiation | Responses name the matched scans and graph snapshot. | No signed read receipt; reader attribution relies on access-log retention. |
| Information disclosure | Every finding and reach read is scoped to the authenticated tenant; identical advisory and package names in another tenant return `not_found`. Errors log only exception types. | Authorized readers can enumerate their own tenant's exposure. |
| Denial of service | `q` is 2–256 characters; the walk is capped at 5,000 findings, 200 assets and 5 advisories, and a truncated answer says so. It is registered as a heavy read. | Broad authorized lookups still consume store and graph resources. |
| Elevation of privilege | Viewer (`finding:read`) access only; mutating methods return 403. | Trusted-proxy or store compromise is outside this route's protection. |

Regression coverage: `tests/api/test_affected.py` (including
`test_answers_never_cross_tenants_even_for_identical_advisories_and_packages`
across every store backend) and `tests/test_mcp_estate_refusal_enumeration.py`.

## Hosted admin key bootstrap

`agent-bom auth mint-admin-key` mints the first admin API key for a hosted tenant
and writes the one-time raw key to a private file. It runs with operator access to
the key store, outside the API, and crosses the operator-to-tenant credential boundary.

| STRIDE | Threat and control | Residual risk |
|---|---|---|
| Spoofing | Only an operator with key-store access can run it; the minted key is bound to the named tenant and role `admin`. | Anyone with operator access to the store can mint keys; protect that access. |
| Tampering | The raw-key file is reserved before minting: created exclusively with mode 0600 (a symlink or existing path is refused), or with `--force` staged beside it and replaced only after the key is written. A refused path or failed mint therefore never leaves a stored key without its file. | `--force` replaces an existing key file by design. |
| Repudiation | The key record carries its name, prefix, tenant, creation and expiry; metadata (never the raw key) is printed. | Operator identity comes from host access logs, not the command. |
| Information disclosure | The raw key is never printed, logged or echoed in errors; only the file path is reported. The OIDC preflight reports variable names, never values. | The raw-key file is a credential at rest until the operator moves it into a secret store. |
| Denial of service | One key per run; an in-memory key store is refused, so keys do not vanish on restart. | None. |
| Elevation of privilege | The key's tenant is explicit and provisioned atomically; it cannot address another tenant. | A leaked raw key grants admin on its tenant until revoked or expired. |

Regression coverage: `tests/test_hosted_admin_key_bootstrap.py`, including
`test_refused_key_file_never_mints_and_failed_mint_keeps_the_old_file`.

## Cryptography inventory and quantum readiness

A large quantum computer would break the public-key algorithms below (Shor);
symmetric primitives keep roughly half their key length (Grover). The real risk
is to signatures that must stay valid for years and to data recorded today and
decrypted later.

| Use | Algorithm | Quantum exposure | Status |
|---|---|---|---|
| SBOM attestations, MCP scan attestations, compliance bundles, VEX exports | Ed25519, plus optional ML-DSA-65 | Ed25519 is forgeable once quantum attacks are practical; these artifacts are long-lived evidence | Hybrid signing available (below) |
| Compliance bundles without an Ed25519 key, export signatures | HMAC-SHA256 (`AGENT_BOM_AUDIT_HMAC_KEY`) | Symmetric; stays strong with a key of 32 bytes or more | Unchanged |
| Audit log hash chain | AES-CMAC with a 128- to 256-bit key from `AGENT_BOM_AUDIT_HMAC_KEY`, or HMAC-SHA256 | Symmetric; use a 32-byte key so CMAC runs with AES-256 | Unchanged |
| Stored cloud connection, endpoint connector, ticketing, webhook, model-key and export secrets | AES-256-GCM `v2:` envelope bound to tenant and record id; legacy Fernet (AES-128-CBC + HMAC) and unbound v2 still read until rewritten | AES-256 holds; AES-128 Fernet tokens drop to about 64-bit quantum security | New writes use bound v2; `agent-bom db reencrypt-secrets` rewrites the rest |
| OAuth authorization server access tokens | RS256 | RSA is breakable, but tokens live 1 hour by default (24 hours maximum), so a future break cannot replay old ones | Documented only, unchanged |
| TLS to the API, UI and gateway | Terminated at the reverse proxy | Recorded traffic is exposed if the key exchange is classical | Operator configuration (below) |

### Hybrid Ed25519 + ML-DSA-65 signing

ML-DSA-65 (FIPS 204) is opt-in and always signs next to Ed25519, never alone:

- `AGENT_BOM_COMPLIANCE_MLDSA65_PRIVATE_KEY_PEM` (or `_FILE`) signs compliance
  bundles, VEX exports and SBOM attestations. It is used only when
  `AGENT_BOM_COMPLIANCE_ED25519_PRIVATE_KEY_PEM` is also set.
- `AGENT_BOM_MCP_SCAN_MLDSA65_PRIVATE_KEY_PEM` (or `_FILE`) signs MCP scan
  attestations next to the dedicated MCP Ed25519 key.
- `AGENT_BOM_REQUIRE_HYBRID_SIGNATURES=true` makes verifiers reject an artifact
  without a valid ML-DSA-65 signature from a trusted key. The CLI verify
  commands also accept `--require-hybrid`.

Keys are unencrypted PKCS#8 PEM. To create one:
`python -c "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as K; from cryptography.hazmat.primitives import serialization as s; print(K.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode())"`.
A key that is set but unusable is logged by reason code, never by value.

Ed25519-only verifiers keep working. DSSE envelopes keep exactly one Ed25519
entry in `signatures`; the ML-DSA-65 signature and the signer list
(`algorithm` and `keyid`, the SHA-256 of the public key) ride in
`_agentBom.additionalSignatures` and `_agentBom.signers`. A compliance bundle
gains `signature_pq` over the body without `signature` and `signature_pq`;
Ed25519 then signs the body without `signature`, so it also covers the ML-DSA
signature and the existing auditor recipe is unchanged. Verifiers choose the
algorithm from the trusted key's type, never from unsigned metadata.
`GET /v1/compliance/verification-key` lists the ML-DSA-65 public key under
`additional_keys` and reports `hybrid_required`.

### Stored secret envelope

New stored secrets are `v2:` + base64url(nonce ‖ ciphertext ‖ tag), AES-256-GCM
with a random 96-bit nonce. The key is derived with HKDF-SHA-256 from each
configured `AGENT_BOM_CONNECTIONS_KEY` key under its own info string, so the
Fernet key is never reused for GCM. Every write binds the owning tenant id and
record id as associated data, and `encrypt_secret` refuses to seal without
them, so a ciphertext copied to another tenant's or record's row fails to
decrypt. This covers all six stored-secret types:

| Type | Table and column | Record id bound |
|---|---|---|
| Cloud connection external id or credential | `cloud_connections.external_id_encrypted` | `id` |
| Endpoint connector client secret | `endpoint_connections.secret` | `id` |
| Export destination secret | `export_destinations.secret_encrypted` | `id` |
| Model provider key | `model_provider_keys.data` → `secret_encrypted` | `provider_key_id` |
| Ticketing connection secret | `ticketing_connections.secret_encrypted` | `id` |
| Webhook signing secret | `webhook_subscriptions.data` → `signing_secret` (`enc:v1:` prefix) | `subscription_id` |

Reads try the bound form first. Rows written before binding (legacy Fernet, or
v2 sealed without context) still open through an explicit fallback that is
counted per type and logged once per process, without the value.
`agent-bom db reencrypt-secrets` rewrites those rows, and rows sealed under a
non-primary key, as bound v2 under the primary key; see
[UPGRADING.md](UPGRADING.md#stored-secrets-rebind-and-key-rotation). After it
reports no pending rows, `AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND=true` refuses
the fallback, so an old ciphertext restored into another row no longer opens.

### Post-quantum TLS at the reverse proxy

OpenSSL 3.5.0 added ML-KEM and changed its default TLS keyshares to offer
X25519MLKEM768 and X25519, preferring the hybrid group. A reverse proxy built
against OpenSSL 3.5 or later therefore negotiates hybrid post-quantum key
exchange with clients that support it, unless its configuration overrides the
group list. If yours sets one, keep `X25519MLKEM768` first, followed by
`X25519`. Clients without support fall back to X25519.

| STRIDE | Threat and control | Residual risk |
|---|---|---|
| Spoofing | Verification trusts only operator-pinned Ed25519 and ML-DSA-65 keys; an ML-DSA key id that does not match a trusted key fails, and a signer list that claims the wrong algorithm for a key fails. | Without the strict policy, an artifact with its ML-DSA signature removed still verifies with Ed25519 alone. |
| Tampering | Tampering with the payload breaks both signatures. A changed ML-DSA signature fails when its key is trusted. GCM authenticates each stored secret and its tenant and record binding; re-encryption swaps a row only if it still holds the value it read. | Until `db reencrypt-secrets` has run and `AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND` is set, a legacy or unbound ciphertext copied between rows by someone with database write access still opens. |
| Repudiation | Each artifact records every signer's algorithm and key id, and verification reports which algorithms were checked. | None beyond key custody. |
| Information disclosure | Private keys and plaintext are never logged; errors carry reason codes only. | Legacy Fernet tokens remain until they are re-encrypted. |
| Denial of service | Additional signatures are capped and size-checked before verification. | An ML-DSA-65 signature adds about 3.3 KB per artifact. |
| Elevation of privilege | No new endpoint or role; the verification-key endpoint returns public keys only. | None. |

An ML-DSA-65 compliance key configured without a usable Ed25519 key stops API
startup instead of being ignored.

Regression coverage: `tests/test_hybrid_signing.py`,
`tests/test_connection_crypto_v2.py`, `tests/test_compliance_signing.py`,
`tests/test_compliance_mldsa_startup.py`, `tests/test_stored_secret_binding.py`,
`tests/test_stored_secret_binding_types.py`, `tests/test_stored_secret_reencrypt.py`,
`tests/test_stored_secret_reencrypt_postgres.py`.
