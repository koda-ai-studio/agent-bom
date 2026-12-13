"""Tenant-owned resources created as tenant A, then probed by id as tenant B.

Each :class:`Owned` records the path-parameter values that address one
resource of tenant A, the templated operations to probe with them, and a
read-back URL that proves the resource still exists for its owner afterwards.

Resources are created through the public API wherever the API can create
them. The few that only arise from external systems are seeded through their
production store and listed in ``SEEDED_THROUGH_STORE`` so a reviewer can see
which ones did not come through the API.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from tests._tenant_estate import TENANTS, Estate, seed_payload

OWNER = TENANTS[0]


@dataclass(frozen=True)
class Probe:
    method: str
    template: str
    body: Any = None
    # Statuses tenant B may get. Refusal unless the id is a per-tenant namespace.
    expect: tuple[int, ...] = (403, 404)
    query: str = ""
    # Statuses the owner's own GET may get; anything but 404 proves the id resolves.
    owner_expect: tuple[int, ...] = (200,)


@dataclass
class Owned:
    kind: str
    params: dict[str, str]
    readback: str
    probes: list[Probe]
    # Strings that identify this resource and must never reach tenant B.
    secrets: list[str] = field(default_factory=list)


# Resources the API cannot create on its own: they only arise from an
# external system (a runtime gateway, a cloud side-scan collector, the
# blueprint drift detector). Seeded through the production store instead.
SEEDED_THROUGH_STORE = {
    "runtime-session": "runtime sessions arrive from the gateway/OTLP ingest, seeded via RuntimeEventStore.put_observation",
    "side-scan-execution": "side-scan executions are created by the cloud collector, seeded via SideScanStateStore.create_or_get",
    "drift-incident": "drift incidents are raised by the blueprint drift detector, seeded via DriftIncidentStore.upsert",
}


def _ok(response, *codes: int) -> dict:
    assert response.status_code in (codes or (200, 201)), (response.request.method, str(response.request.url), response.text[:400])
    return response.json() if response.content else {}


def _post(estate: Estate, path: str, body: Any = None, headers: dict[str, str] | None = None) -> dict:
    merged = estate.headers(OWNER) | (headers or {})
    return _ok(estate.client.request("POST", path, json=body, headers=merged), 200, 201, 202)


def _ref(marker: str) -> str:
    """Caller-chosen id for a resource. Tenant B echoes ids it sends, so ids never carry the marker."""
    return "ref-" + marker[-12:].lower()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _identity_family(estate: Estate, marker: str) -> list[Owned]:
    from agent_bom.api.behaviour_profile_store import InMemoryBehaviourProfileStore, set_behaviour_profile_store
    from agent_bom.runtime.behaviour_profile.models import Observation

    identity = _post(estate, "/v1/identities", {"agent_id": f"{marker}-agent", "owner": marker})["identity"]
    identity_id = identity["identity_id"]
    profiles = InMemoryBehaviourProfileStore()
    set_behaviour_profile_store(profiles)
    profiles.record(
        Observation(
            tenant_id=OWNER,
            identity_id=identity_id,
            issuer="agent-bom",
            upstream_id=marker,
            upstream_name=marker,
            tool="read_file",
            destination="https://example.invalid",
            observed_at=_now(),
            profile_id="binding",
            profile_revision=1,
        )
    )
    profile = estate.get(OWNER, f"/v1/identities/{identity_id}/behaviour-profile")
    assert profile.status_code == 200
    assert profile.json()["observations"][0]["upstream_name"] == marker
    grant = _post(estate, f"/v1/identities/{identity_id}/jit-grants", {"tool_name": "read_file", "ttl_seconds": 600, "reason": marker})
    grant_id = (grant.get("grant") or grant)["grant_id"]
    cap = _post(estate, "/v1/conditional-access-policies", {"name": marker})["policy"]
    review = _post(estate, "/v1/identities/access-reviews", {"name": marker, "subjects": [{"id": f"{marker}-subject"}]})
    campaign_id = review["campaign"]["campaign_id"]
    item_id = review["items"][0]["item_id"]
    posture = _post(
        estate,
        "/v1/device-posture",
        {"source": "generic", "payload": {"signals": [{"device_id": f"{_ref(marker)}-device", "managed": True}]}},
    )
    assert posture["ingested"] == 1, posture
    return [
        Owned(
            "agent-identity",
            {"identity_id": identity_id},
            f"/v1/identities/{identity_id}",
            [
                Probe("GET", "/v1/identities/{identity_id}"),
                Probe("GET", "/v1/identities/{identity_id}/jit-grants"),
                Probe("GET", "/v1/identities/{identity_id}/behaviour-profile"),
                Probe(
                    "POST", "/v1/identities/{identity_id}/delegations", {"delegatee": "probe-agent", "scopes": ["read"], "ttl_seconds": 600}
                ),
                Probe("POST", "/v1/identities/{identity_id}/jit-grants", {"tool_name": "read_file", "ttl_seconds": 600, "reason": "probe"}),
                Probe("POST", "/v1/identities/{identity_id}/jit-requests", {"tool_name": "read_file", "reason": "probe"}),
                Probe("POST", "/v1/identities/{identity_id}/rotate", {}),
                Probe("POST", "/v1/identities/{identity_id}/revoke", {"reason": "probe"}),
            ],
        ),
        Owned(
            "identity-jit-grant",
            {"grant_id": grant_id},
            f"/v1/identities/{identity_id}/jit-grants",
            [
                Probe("POST", "/v1/identity-jit-grants/{grant_id}/approve", {}),
                Probe("POST", "/v1/identity-jit-grants/{grant_id}/deny", {"reason": "probe"}),
                Probe("POST", "/v1/identity-jit-grants/{grant_id}/revoke", {"reason": "probe"}),
            ],
        ),
        Owned(
            "conditional-access-policy",
            {"policy_id": cap["policy_id"]},
            f"/v1/conditional-access-policies/{cap['policy_id']}",
            [
                Probe("GET", "/v1/conditional-access-policies/{policy_id}"),
                Probe("POST", "/v1/conditional-access-policies/{policy_id}/disable", {}),
                Probe("POST", "/v1/conditional-access-policies/{policy_id}/enable", {}),
            ],
        ),
        Owned(
            "access-review",
            {"campaign_id": campaign_id, "item_id": item_id},
            f"/v1/identities/access-reviews/{campaign_id}",
            [
                Probe("GET", "/v1/identities/access-reviews/{campaign_id}"),
                Probe("GET", "/v1/identities/access-reviews/{campaign_id}/evidence"),
                Probe(
                    "POST",
                    "/v1/identities/access-reviews/{campaign_id}/items/{item_id}/decision",
                    {"decision": "revoke_recommended", "note": "probe"},
                ),
            ],
        ),
        Owned(
            "device-posture",
            {"device_id": f"{_ref(marker)}-device"},
            f"/v1/device-posture/{_ref(marker)}-device",
            [Probe("GET", "/v1/device-posture/{device_id}")],
        ),
    ]


def _secret_backed_family(estate: Estate, marker: str) -> list[Owned]:
    canary = estate.canary
    credential = _post(
        estate,
        "/v1/credentials",
        {"display_name": marker, "provider": "aws", "external_ref": f"arn:aws:secretsmanager:us-east-1:111111111111:secret:{marker}"},
    )
    cloud = _post(
        estate,
        "/v1/cloud/connections",
        {
            "provider": "aws",
            "display_name": marker,
            "role_ref": "arn:aws:iam::111111111111:role/probe",
            "external_id": canary,
            "auto_scan_on_create": False,
        },
    )
    provider_key = _post(estate, "/v1/model-keys/providers", {"provider": "openai", "display_name": marker, "api_key": canary})
    pk_id = provider_key["provider_key_id"]
    virtual = _post(estate, f"/v1/model-keys/providers/{pk_id}/virtual-keys", {"holder_id": marker})
    virtual_id = virtual["virtual_key_record"]["virtual_key_id"]
    ticketing = _post(
        estate,
        "/v1/ticketing/connections",
        {
            "provider": "jira",
            "display_name": marker,
            "endpoint": "https://tickets.example.com",
            "transport": "rest",
            "auth_method": "api_token",
            "auth_params": {"email": "owner@example.com"},
            "secret": canary,
        },
    )
    endpoint = _post(
        estate,
        "/v1/endpoint-connectors",
        {"name": marker, "provider": "crowdstrike", "account_id": secrets.token_hex(16), "client_id": "probe", "client_secret": canary},
    )
    webhook = _post(estate, "/v1/webhooks", {"url": "https://hooks.example.com/probe", "description": marker})
    sub_id = webhook["subscription"]["subscription_id"]
    signing = str(webhook.get("signing_secret") or "")
    destination = _post(estate, "/v1/exports/destinations", {"kind": "s3", "display_name": marker})
    export_schedule = _post(
        estate, "/v1/exports/schedules", {"name": marker, "cron_expression": "0 3 * * *", "destination_id": destination["id"]}
    )
    return [
        Owned(
            "credential-ref",
            {"credential_ref_id": credential["credential_ref_id"]},
            f"/v1/credentials/{credential['credential_ref_id']}",
            [
                Probe("GET", "/v1/credentials/{credential_ref_id}"),
                Probe("PUT", "/v1/credentials/{credential_ref_id}", {"display_name": "probe"}),
                Probe("POST", "/v1/credentials/{credential_ref_id}/test", {}),
                Probe("DELETE", "/v1/credentials/{credential_ref_id}"),
            ],
        ),
        Owned(
            "cloud-connection",
            {"connection_id": cloud["id"]},
            f"/v1/cloud/connections/{cloud['id']}",
            [
                Probe("GET", "/v1/cloud/connections/{connection_id}"),
                Probe("PATCH", "/v1/cloud/connections/{connection_id}", {"scan_interval_minutes": None}),
                Probe("POST", "/v1/cloud/connections/{connection_id}/scan", {}),
                Probe("POST", "/v1/cloud/connections/{connection_id}/test", {}),
                Probe("DELETE", "/v1/cloud/connections/{connection_id}"),
            ],
            secrets=[canary],
        ),
        Owned(
            "model-provider-key",
            {"provider_key_id": pk_id},
            f"/v1/model-keys/providers/{pk_id}",
            [
                Probe("GET", "/v1/model-keys/providers/{provider_key_id}"),
                Probe("POST", "/v1/model-keys/providers/{provider_key_id}/virtual-keys", {"holder_id": "probe"}),
                Probe("DELETE", "/v1/model-keys/providers/{provider_key_id}"),
            ],
            secrets=[canary],
        ),
        Owned(
            "model-virtual-key",
            {"virtual_key_id": virtual_id},
            "/v1/model-keys/virtual-keys",
            [Probe("POST", "/v1/model-keys/virtual-keys/{virtual_key_id}/revoke", {})],
            secrets=[virtual["virtual_key"]],
        ),
        Owned(
            "ticketing-connection",
            {"connection_id": ticketing["id"]},
            f"/v1/ticketing/connections/{ticketing['id']}",
            [Probe("GET", "/v1/ticketing/connections/{connection_id}"), Probe("DELETE", "/v1/ticketing/connections/{connection_id}")],
            secrets=[canary],
        ),
        Owned(
            "endpoint-connector",
            {"connection_id": endpoint["id"]},
            "/v1/endpoint-connectors",
            [
                Probe("GET", "/v1/endpoint-connectors/{connection_id}/devices"),
                Probe("PATCH", "/v1/endpoint-connectors/{connection_id}", {"enabled": False}),
                Probe("POST", "/v1/endpoint-connectors/{connection_id}/sync", {}),
            ],
            secrets=[canary],
        ),
        Owned(
            "webhook-subscription",
            {"subscription_id": sub_id},
            f"/v1/webhooks/{sub_id}",
            [
                Probe("GET", "/v1/webhooks/{subscription_id}"),
                Probe("POST", "/v1/webhooks/{subscription_id}/disable", {}),
                Probe("POST", "/v1/webhooks/{subscription_id}/enable", {}),
                Probe("POST", "/v1/webhooks/{subscription_id}/test", {}),
                Probe("DELETE", "/v1/webhooks/{subscription_id}"),
            ],
            secrets=[signing] if signing else [],
        ),
        Owned(
            "export-destination",
            {"destination_id": destination["id"]},
            f"/v1/exports/destinations/{destination['id']}",
            [
                Probe("GET", "/v1/exports/destinations/{destination_id}"),
                Probe("POST", "/v1/exports/destinations/{destination_id}/run", {}),
                Probe("DELETE", "/v1/exports/destinations/{destination_id}"),
            ],
        ),
        Owned(
            "export-schedule",
            {"schedule_id": export_schedule["schedule_id"]},
            "/v1/exports/schedules",
            [
                Probe("PUT", "/v1/exports/schedules/{schedule_id}/toggle", {"enabled": False}),
                Probe("DELETE", "/v1/exports/schedules/{schedule_id}"),
            ],
        ),
    ]


def _governance_family(estate: Estate, marker: str) -> list[Owned]:
    blueprint = _post(estate, "/v1/governance/blueprints", {"name": marker, "owner": marker})
    bp_id = blueprint["blueprint"]["blueprint_id"]
    version = str(blueprint["version"]["version"])
    exception = _post(estate, "/v1/exceptions", {"vuln_id": "CVE-2026-71001", "package_name": "shared-pkg", "reason": marker})
    false_positive = _post(estate, "/v1/findings/false-positive", {"vulnerability_id": "CVE-2026-71001", "package": "shared-pkg"})
    feedback = _post(
        estate,
        "/v1/findings/feedback",
        {"vulnerability_id": "CVE-2026-71001", "package": "shared-pkg", "state": "accepted_risk", "reason": marker},
    )
    triage = _post(estate, "/v1/findings/triage", {"vulnerability_id": "CVE-2026-71001", "package": "shared-pkg"})
    policy = _post(estate, "/v1/gateway/policies", {"name": marker})
    preset = f"{_ref(marker)}-preset"
    _post(estate, "/v1/graph/presets", {"name": preset, "filters": {}})
    advisory = f"OPADV-{_ref(marker)}"
    _post(
        estate,
        "/v1/intel/operator-advisories",
        {
            "id": advisory,
            "summary": marker,
            "severity": "high",
            "affected": [{"ecosystem": "npm", "name": "shared-pkg", "versions": ["1.0.0"]}],
        },
    )
    campaigns = estate.get(OWNER, "/v1/campaigns").json()["campaigns"]
    assert campaigns, "tenant A has a remediation campaign for its seeded finding"
    campaign_id = campaigns[0]["id"]
    return [
        Owned(
            "governance-blueprint",
            {"blueprint_id": bp_id, "version": version},
            f"/v1/governance/blueprints/{bp_id}",
            [
                Probe("GET", "/v1/governance/blueprints/{blueprint_id}"),
                Probe("GET", "/v1/governance/blueprints/{blueprint_id}/diff", query="from_version=1&to_version=1"),
                Probe("GET", "/v1/governance/blueprints/{blueprint_id}/versions"),
                Probe("GET", "/v1/governance/blueprints/{blueprint_id}/versions/{version}"),
                Probe("POST", "/v1/governance/blueprints/{blueprint_id}/versions", {}),
                Probe("POST", "/v1/governance/blueprints/{blueprint_id}/versions/{version}/submit", {}),
                Probe("POST", "/v1/governance/blueprints/{blueprint_id}/versions/{version}/approve", {}),
                Probe("POST", "/v1/governance/blueprints/{blueprint_id}/versions/{version}/reject", {"note": "probe"}),
            ],
        ),
        Owned(
            "vuln-exception",
            {"exception_id": exception["exception_id"]},
            f"/v1/exceptions/{exception['exception_id']}",
            [
                Probe("GET", "/v1/exceptions/{exception_id}"),
                Probe("PUT", "/v1/exceptions/{exception_id}/approve"),
                Probe("PUT", "/v1/exceptions/{exception_id}/revoke"),
                Probe("DELETE", "/v1/exceptions/{exception_id}"),
            ],
        ),
        Owned(
            "false-positive",
            {"fp_id": false_positive["id"]},
            "/v1/findings/feedback",
            [Probe("DELETE", "/v1/findings/false-positive/{fp_id}")],
        ),
        Owned(
            "finding-feedback",
            {"feedback_id": feedback["id"]},
            "/v1/findings/feedback",
            [Probe("DELETE", "/v1/findings/feedback/{feedback_id}")],
        ),
        Owned(
            "finding-triage",
            {"triage_id": triage["id"]},
            "/v1/findings/triage",
            [
                Probe(
                    "PUT",
                    "/v1/findings/triage/{triage_id}/decision",
                    {"decision": "not_affected", "justification": "component_not_present"},
                )
            ],
        ),
        Owned(
            "gateway-policy",
            {"policy_id": policy["policy_id"]},
            f"/v1/gateway/policies/{policy['policy_id']}",
            [
                Probe("GET", "/v1/gateway/policies/{policy_id}"),
                Probe("PUT", "/v1/gateway/policies/{policy_id}", {"name": "probe"}),
                Probe("DELETE", "/v1/gateway/policies/{policy_id}"),
            ],
        ),
        Owned("graph-preset", {"name": preset}, "/v1/graph/presets", [Probe("DELETE", "/v1/graph/presets/{name}")]),
        Owned(
            "operator-advisory",
            {"advisory_id": advisory},
            "/v1/intel/operator-advisories",
            [
                Probe("GET", "/v1/intel/operator-advisories/{advisory_id}/matches"),
                Probe("DELETE", "/v1/intel/operator-advisories/{advisory_id}"),
            ],
        ),
        Owned(
            "risk-campaign",
            {"campaign_id": campaign_id},
            "/v1/campaigns",
            [
                Probe("PATCH", "/v1/campaigns/{campaign_id}", {"owner": "probe", "version": 1}),
                Probe("POST", "/v1/campaigns/{campaign_id}/verify", {"version": 1}),
                Probe("POST", "/v1/campaigns/{campaign_id}/tickets", {"connection_id": "probe"}),
                Probe("POST", "/v1/campaigns/{campaign_id}/tickets/sync", {}),
            ],
        ),
    ]


def _scan_family(estate: Estate, marker: str) -> list[Owned]:
    job = estate.job_ids[OWNER]
    second = _post(estate, "/v1/results/push", seed_payload(OWNER, marker, estate.canary) | {"idempotency_key": f"{marker}-second"})
    scans = [job, second["job_id"]]
    correlation = _post(
        estate, "/v1/graph/correlations", {"name": marker, "scan_ids": scans, "max_age_hours": 24}, headers={"Idempotency-Key": marker}
    )
    correlation_id = (correlation.get("correlation") or correlation)["correlation_id"]
    scenario = _post(estate, "/v1/graph/scenarios", {"name": marker, "base_scan_id": job})["scenario"]
    schedule = _post(estate, "/v1/schedules", {"name": marker, "cron_expression": "0 3 * * *"})
    source = _post(
        estate,
        "/v1/sources",
        {"display_name": marker, "kind": "scan.repo", "config": {"scan_request": {"repo_url": "https://github.com/example/repo"}}},
    )
    dataset = _post(estate, f"/v1/datasets/{_ref(marker)}-dataset/versions", {"metadata": {"owner": marker}})["dataset"]
    evaluation = _post(estate, "/v1/evaluations", {"name": marker})["evaluation"]
    blueprint_id = estate.get(OWNER, "/v1/runtime/blueprints").json()["blueprints"][0]["blueprint_id"]
    connector_id = estate.get(OWNER, "/v1/registry?limit=1").json()["servers"][0]["id"]
    assignment = _post(estate, "/v1/mcp-config/assignments", {"name": marker, "profile_id": blueprint_id, "connector_ids": [connector_id]})
    config_id = (assignment.get("assignment") or assignment)["config_id"]
    return [
        Owned(
            "graph-correlation",
            {"correlation_id": correlation_id},
            f"/v1/graph/correlations/{correlation_id}",
            [
                Probe("GET", "/v1/graph/correlations/{correlation_id}"),
                # 409 until the correlation run completes: still "found", unlike B's 404.
                Probe("GET", "/v1/graph/correlations/{correlation_id}/runtime-facts", owner_expect=(200, 409)),
            ],
        ),
        Owned(
            "graph-scenario",
            {"scenario_id": scenario["scenario_id"]},
            f"/v1/graph/scenarios/{scenario['scenario_id']}",
            [
                Probe("GET", "/v1/graph/scenarios/{scenario_id}"),
                Probe("GET", "/v1/graph/scenarios/{scenario_id}/comparison", query=f"scan_id={job}"),
                Probe(
                    "PUT",
                    "/v1/graph/scenarios/{scenario_id}",
                    {"scenario_id": scenario["scenario_id"], "expected_revision": 1, "name": "probe"},
                ),
                Probe("DELETE", "/v1/graph/scenarios/{scenario_id}", query="expected_revision=1"),
            ],
        ),
        Owned(
            "scan-schedule",
            {"schedule_id": schedule["schedule_id"]},
            f"/v1/schedules/{schedule['schedule_id']}",
            [
                Probe("GET", "/v1/schedules/{schedule_id}"),
                Probe("PUT", "/v1/schedules/{schedule_id}/toggle", {"enabled": False}),
                Probe("DELETE", "/v1/schedules/{schedule_id}"),
            ],
        ),
        Owned(
            "source",
            {"source_id": source["source_id"]},
            f"/v1/sources/{source['source_id']}",
            [
                Probe("GET", "/v1/sources/{source_id}"),
                Probe("GET", "/v1/sources/{source_id}/jobs"),
                Probe("PUT", "/v1/sources/{source_id}", {"display_name": "probe"}),
                Probe("POST", "/v1/sources/{source_id}/run", {}),
                Probe("POST", "/v1/sources/{source_id}/test", {}),
                Probe("DELETE", "/v1/sources/{source_id}"),
            ],
        ),
        Owned(
            "dataset-version",
            {"dataset_id": dataset["dataset_id"], "version_id": dataset["version_id"]},
            f"/v1/datasets/{dataset['dataset_id']}/versions/{dataset['version_id']}",
            [
                Probe("GET", "/v1/datasets/{dataset_id}/versions", expect=(200,)),
                Probe("GET", "/v1/datasets/{dataset_id}/versions/{version_id}"),
                # Dataset ids are a per-tenant namespace: B writing to the same id creates B's own dataset.
                Probe("POST", "/v1/datasets/{dataset_id}/versions", {"metadata": {"owner": "probe"}}, expect=(201,)),
            ],
            secrets=[dataset["version_id"]],
        ),
        Owned(
            "evaluation-run",
            {"evaluation_id": evaluation["evaluation_id"]},
            f"/v1/evaluations/{evaluation['evaluation_id']}",
            [Probe("GET", "/v1/evaluations/{evaluation_id}")],
        ),
        Owned(
            "mcp-config-assignment",
            {"config_id": config_id},
            f"/v1/mcp-config/assignments/{config_id}",
            [
                Probe("GET", "/v1/mcp-config/assignments/{config_id}"),
                Probe("GET", "/v1/mcp-config/{config_id}/mcp.json"),
                Probe(
                    "PUT",
                    "/v1/mcp-config/assignments/{config_id}",
                    {"expected_revision": 1, "name": "probe", "profile_id": blueprint_id, "connector_ids": [connector_id]},
                ),
                Probe("POST", "/v1/mcp-config/assignments/{config_id}/revoke", {}),
            ],
        ),
    ]


def _control_family(estate: Estate) -> list[Owned]:
    keys = estate.get(OWNER, "/v1/auth/keys").json()["keys"]
    key_id = next(row["key_id"] for row in keys if row["name"] == f"{OWNER}-key")
    return [
        Owned(
            "api-key",
            {"key_id": key_id},
            "/v1/auth/keys",
            [Probe("POST", "/v1/auth/keys/{key_id}/rotate", {}), Probe("DELETE", "/v1/auth/keys/{key_id}")],
        ),
        Owned(
            "scan-job",
            {"job_id": estate.job_ids[OWNER]},
            f"/v1/scan/{estate.job_ids[OWNER]}",
            [Probe("POST", "/v1/scan/{job_id}/cancel"), Probe("DELETE", "/v1/scan/{job_id}")],
        ),
        Owned(
            "fleet-agent",
            {"agent_id": estate.fleet_ids[OWNER]},
            f"/v1/fleet/{estate.fleet_ids[OWNER]}",
            [
                Probe("PUT", "/v1/fleet/{agent_id}", {"owner": "cross-tenant-probe"}),
                Probe("PUT", "/v1/fleet/{agent_id}/state", {"state": "decommissioned", "reason": "cross-tenant probe"}),
                Probe("POST", "/v1/fleet/{agent_id}/quarantine"),
            ],
        ),
        Owned(
            "tenant",
            {"tenant_id": OWNER},
            "/v1/findings",
            [
                Probe("DELETE", "/v1/tenant/{tenant_id}/data"),
                Probe("POST", "/v1/auth/trial-tenants/{tenant_id}/suspend", {}),
                Probe("POST", "/v1/auth/trial-tenants/{tenant_id}/resume", {}),
                Probe("POST", "/v1/auth/trial-tenants/{tenant_id}/revoke", {}),
                Probe("POST", "/v1/auth/trial-tenants/{tenant_id}/cleanup/retry", {}),
            ],
        ),
    ]


def _seeded_family(estate: Estate, marker: str) -> list[Owned]:
    from agent_bom.api.drift_incident_store import DriftIncident, get_drift_incident_store
    from agent_bom.api.runtime_event_store import get_runtime_event_store
    from agent_bom.api.storage.runtime_records import RuntimeObservationRecord
    from agent_bom.cloud.side_scan_lifecycle import get_side_scan_state_store, new_side_scan_execution

    session_id = f"{_ref(marker)}-session"
    get_runtime_event_store().put_observation(
        RuntimeObservationRecord(
            tenant_id=OWNER,
            observation_id=f"{marker}-obs",
            session_id=session_id,
            observed_at=_now(),
            agent_name=marker,
            tool_name="read_file",
        )
    )
    execution = get_side_scan_state_store().create_or_get(
        new_side_scan_execution(
            tenant_id=OWNER,
            provider="aws",
            account_id="111111111111",
            target_id=f"{marker}-volume",
            collector_id="probe",
            idempotency_key=marker,
        )
    )
    incident_id = f"{_ref(marker)}-incident"
    get_drift_incident_store().upsert(
        DriftIncident(
            incident_id=incident_id,
            tenant_id=OWNER,
            blueprint_id=marker,
            status="drift_detected",
            drift_score=0.5,
            violation_count=1,
            warning_count=0,
            top_violations=[{"tool": marker}],
            first_detected_at=_now(),
            last_detected_at=_now(),
        )
    )
    return [
        Owned(
            "runtime-session",
            {"session_id": session_id},
            f"/v1/runtime/sessions/{session_id}/observations",
            [Probe("GET", "/v1/runtime/sessions/{session_id}/observations")],
        ),
        Owned(
            "side-scan-execution",
            {"execution_id": execution.execution_id},
            f"/v1/cloud/side-scan/{execution.execution_id}",
            [Probe("GET", "/v1/cloud/side-scan/{execution_id}")],
        ),
        Owned(
            "drift-incident",
            {"incident_id": incident_id},
            "/v1/runtime/drift/incidents",
            [Probe("POST", "/v1/runtime/drift/incidents/{incident_id}/resolve", {"note": "probe"})],
        ),
    ]


FAMILIES: tuple[Callable[[Estate, str], list[Owned]], ...] = (
    _identity_family,
    _secret_backed_family,
    _governance_family,
    _scan_family,
    _seeded_family,
)


def create_owned(estate: Estate) -> list[Owned]:
    marker = estate.markers[OWNER]
    owned: list[Owned] = []
    for family in FAMILIES:
        owned.extend(family(estate, marker))
    owned.extend(_control_family(estate))
    return owned
