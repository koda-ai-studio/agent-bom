# Govern agent-bom with agent-bom

The `agent_bom_operator` runtime blueprint and `self-governance` gateway policy
are the reference path for routing an operator agent through the same controls
used for customer workloads. They are opt-in: installing agent-bom does not
silently intercept developer tools.

## First command → evidence → next step

Start in audit mode so risky calls warn while safe read, scan, graph, and audit
operations continue:

```bash
agent-bom gateway init-policy \
  --template self-governance \
  --mode audit \
  --output self-governance.json

agent-bom gateway serve \
  --policy self-governance.json \
  --upstreams deploy/helm/agent-bom/examples/gateway-upstreams.example.yaml
```

The gateway records redaction-safe decisions with actor/profile, target/tool,
policy, reason, trace, and durable event identifiers. Review them in **Runtime →
Live Feed**, `GET /v1/gateway/feed`, and the tenant-scoped audit surface. Raw
arguments, results, prompts, and credential values are not persisted.

After reviewing warnings, render the same policy in enforce mode. A safe scanner
or graph read is allowed; dangerous execution, secret-path access, and unknown
egress are blocked and audited:

```bash
agent-bom gateway init-policy \
  --template self-governance \
  --mode enforce \
  --output self-governance.json
```

For a managed non-loopback deployment, bind the caller identity to an MCP client
assignment whose `profile_id` is `agent_bom_operator`, enable gateway profile
enforcement, and use the shared Postgres control-plane store. Unknown, revoked,
expired, cross-tenant, under-scoped, and out-of-contract callers fail closed.

The deployment's own configuration posture remains a separate evidence surface:

```bash
agent-bom self-audit
curl -H "Authorization: Bearer $AGENT_BOM_TOKEN" https://agent-bom.example/v1/self-posture
```

The dashboard **Self-audit** page reads the same API result. Unknown runtime or
database state remains `unknown`; it is never converted into a passing control.

MCP operators can request the same posture and durable activity without adding
another tool:

```text
gateway_status(include_activity=true, include_self_posture=true)
```

When activity is paged, pass the returned `activity.next_cursor` back as
`activity_cursor`. Cursor expiry is explicit; it never silently restarts at the
newest event.

## Investigate a gateway decision

Open **Runtime → Defender** after the gateway has submitted activity. Start with a denied decision or filter by agent, tool or source. Each window shows up to 100 retained submissions in reverse ingestion order. Older windows can contain more of the same session. Counts and search cover the current window only.

Select a branch to see its reported identity, policy, reason and event identifiers. A recorded allow decision does not establish execution. A blocked result can follow execution. Confirm caller assertions against independent gateway logs and the owner in Fleet before responding.

1. Match the source, tenant, session, tool and trace. Review the exact agent ID and current lifecycle. With tenant AI enabled, an administrator can optionally prioritize the three checks. Only fixed flags enter the prompt. The model cannot change policy, authorize a response or determine the retest result.
2. Under **Response & retest**, type the reviewed fleet ID to request quarantine. This changes fleet state and installs an enforcing deny policy for that ID. Development evidence, expired events and mismatched fleet revisions cannot initiate this action. If the request fails, inspect both the lifecycle and policy before retrying. The two writes can fail independently.
3. Run **Retest quarantine policy**. It reads current fleet state and evaluates the isolated policy with empty arguments for the recorded tool and an unrelated control ID. Both the expected denial and control allowance are required. No call goes to the tool. Inconclusive or missing evidence leaves the investigation open.
4. Check live enforcement independently. Confirm the expected policy revision reached the gateway and review fresh audit records. Cloud grants and credentials require separate review. To roll back after owner approval, restore the previous lifecycle in Fleet, check the quarantine policy is disabled and verify normal traffic.

The API reads the authenticated tenant’s gateway ledger at `GET /v1/gateway/defender`. Administrative operations pin an ingestion ordinal and event digest. The digest binds the selection to a retained record. It does not authenticate its producer.

### What each data source enables

| Input | Join or check | Available action |
|---|---|---|
| Gateway record | Tenant, source, session, reported agent and identity, development context | Review a branch and inspect its provenance. Missing session, agent or source keeps the record separate. |
| Fleet record | Exact tenant and agent ID | Show the current owner and lifecycle. A display name or alias cannot authorize containment. |
| Reviewed revision | Event ordinal and digest, fleet update time and eligible lifecycle | Request quarantine. The fleet store checks the revision during the write, so two concurrent requests cannot both claim it. |
| Enforcing quarantine policy | Exact policy ID, single agent binding, unrestricted deny rule, current quarantined state | Test the recorded tool against the target and an unrelated control. Extra restrictions leave the outcome inconclusive. |
| Optional AI provider | Tenant opt-in and a configured model | Reorder the same three checks. Missing output or a model error leaves the manual workflow available. |

The activity ledger and fleet store have independent update times. Fleet identity is current context, not a reconstruction of ownership at event time. Recheck ownership after a handoff. A scan, vulnerability match or modeled access path alone cannot initiate containment.
