# Agent evidence identity

Push inventory with `agent-bom fleet sync --push-url https://control-plane.example`
using the deployment's configured credentials. Inspect the returned fleet
records and retain their tenant-scoped `agent_id` for control-plane operations.
The current CLI includes a canonical inventory ID with each agent.

Custom `POST /v1/fleet/sync` producers must supply a non-empty, source-scoped
`canonical_id` for each agent. Name-only payloads return 422. Duplicate IDs,
ambiguous existing identities, and attempts to rebind an ID from another source
return 409. Keep the ID constant when changing a display name. Provider-native
IDs must include their provider/account/deployment scope; a name is not a
provider identity.

Persisted observations carry `agent_id` and/or `agent_canonical_id` separately
from their display labels. Inventory bindings establish inventory membership;
they do not authenticate a workload or prove that an action executed. Runtime
identity verification still belongs to the authenticated gateway boundary.

The manifest returns `agent_ids` and `agent_binding` on server rows. Graph
relationships and UI ownership use those IDs or explicit inventory membership.
Old observations without identity evidence remain `unbound`, even if their
label is currently unique. Recollect inventory to establish new identity-bearing
receipts; do not backfill identities by matching names. Legacy records remain
available rather than being silently reassigned or deleted.

Agent detail accepts an exact canonical ID in `/v1/agents/{identifier}`. Legacy
name URLs remain a navigation convenience only when the name is unique; an
ambiguous name returns 409. Scan-history and finding joins require explicit
agent and server IDs. Findings without identity-bearing evidence remain in the
source scan but are not attributed to an individual agent through a name.

This is fail-closed attribution: missing identity produces an unknown binding,
not a guessed owner, permission, runtime relationship, or clean assessment.

## One project, one agent

A project scan (`agent-bom scan -p <dir>`, or an API scan of a directory)
observes the same project through several collectors: its MCP config
(`.mcp.json`, `.vscode/mcp.json`, …), package manifests, AI-component imports,
code-defined framework agents, filesystem, and SAST. Discovery collapses every
collector rooted at the same directory into one `project:<dir name>` agent whose
canonical ID is the manifest-rooted project ID. The contributing collectors are
listed in the agent's `metadata.evidence_sources`; code-defined agent
constructs are recorded as `metadata.code_agents` (and on the graph node as
`code_agents`) rather than as extra agents. Framework agents that take part in
multi-agent delegation keep their own graph nodes. Only servers with the
`mcp-server` surface count as MCP servers.

Every surface counts agents the same way: distinct canonical agent IDs in the
tenant's completed scans, latest observation first. `/v1/inventory`,
`/v1/agents` (unless the API host is bound to the tenant; see
[DEPLOY_PLATFORM.md](DEPLOY_PLATFORM.md)), posture counts,
inventory summary, and the graph report the same number for the same scans.

## Persisted gateway behaviour evidence

After provisioning a managed identity and its canonical runtime client profile,
run the gateway with runtime profile enforcement set to `enforce` (or `warn`
during migration). Tool requests that reach tool-policy evaluation produce a
`runtime.behaviour.profile.v1` record. Read it with an authenticated control-plane
request, substituting the managed identity ID returned during provisioning:

```bash
curl --fail --header "Authorization: Bearer $AGENT_BOM_API_KEY" \
  "$CONTROL_PLANE_URL/v1/identities/$IDENTITY_ID/behaviour-profile?issuer=agent-bom&limit=100&offset=0"
```

The response contains observations, bounded alerts, pagination, and an observed
request graph. Follow `pagination.has_more` with the next offset; `graph.page_only`
identifies a graph containing only that page. Alerts remain the full bounded
profile alert set on every page. Review `novel_upstream` against the known baseline
and `credential_outside_binding` against the indicated canonical profile revision.
Neither alert grants permissions or automatically quarantines another identity.

Profiles are keyed by tenant, managed `identity_id`, and the canonical profile's
issuer. Display names never establish identity. Operators must scope external
issuers to their account/deployment; upstream `account_id` further separates
same-name resources across accounts. Changing a name cannot transfer a profile.
SQLite is durable by default; Postgres uses the same key with forced tenant RLS
and atomic row locking. Gateway and API must share the same SQLite state path
on a single node, or the same Postgres deployment across processes/containers;
profiles are not synchronized through the audit sink. Explicit ephemeral-store
mode reports `durable: false`.
Run database migrations before rolling out the new API/gateway version; rollback
retains the profile table and its historical evidence.

Each observation records tool, upstream identity, destination origin, canonical
profile ID/revision, policy decision, and first/last observed timestamps. Configure
an upstream's `credential_reference: connection:<id>` to match a canonical
assignment's `connection_ids`; this is a reference, never a credential value.
References are operator declarations, not proof of which credential an upstream
accepted. Authentication without an attributable reference makes the profile
`incomplete`.
Upstream URL paths contribute only to an opaque resource digest; queries, headers,
arguments, response bodies and credential values are not stored in the profile.

The first observed upstream establishes a baseline; a later new upstream raises
`novel_upstream`. Repeated facts update timestamps without inflating call counts.
At 512 distinct observations or alerts, the profile retains prior evidence and
reports `truncated: true` and `status: incomplete`. No observations means
`unobserved`, not clean. Requests rejected before canonical profile resolution or
before tool-policy evaluation are outside this profile and retain their existing
gateway audit records. Runtime profile mode `off` does not collect these profiles.

Graph edges are `observed_request` with `evidence_type: observed` and
`execution_status: not_verified`. Allowed and denied policy decisions are request
evidence, not successful execution, reachability, or a learned authorization policy.
Profiles are operational evidence, not an independently signed append-only audit
log: a database administrator can alter or remove them. Preserve the gateway audit
sink separately when independent retention is required.
