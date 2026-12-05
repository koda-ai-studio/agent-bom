"""Templated ``{id}`` routes: tenant B addressing tenant A's resources by id.

``test_http_tenant_isolation_matrix.py`` sweeps every GET it can fill from the
seeded scan evidence. Everything else that takes a path parameter is covered
here: each resource is created as tenant A (``tests/_tenant_owned_resources.py``),
then every templated read and write that addresses it is sent as tenant B.

Tenant B must get 403 or 404, must not see A's marker, canary secret or the
resource's own secrets, and A must still read the resource afterwards. The
coverage test fails when a mounted templated route is neither probed here,
filled by the matrix sweep, nor listed with a reason below.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet

from agent_bom.api import audit_log as audit_log_mod
from agent_bom.api import drift_incident_store, runtime_event_store
from agent_bom.api.routes import ticketing
from agent_bom.cloud import side_scan_lifecycle
from tests._tenant_estate import GET_SKIPS, MATRIX_FILL_PARAMS, TENANTS, Estate, build_estate, operations, path_params
from tests._tenant_owned_resources import SEEDED_THROUGH_STORE, Owned, create_owned

ATTACKER = TENANTS[1]
REFUSED = {403, 404}

# Path parameters that name a catalog entry or a provider, not a tenant-owned
# record. Swept as tenant B with the no-leak assertions; any status but 5xx.
CATALOG_GETS = {
    "/v1/cloud/{provider}/cis-benchmark": "aws",
    "/v1/cloud/{provider}/inventory": "aws",
    "/v1/cloud/accounts/{account_ref}/summary": "aws:111111111111",
    "/v1/connectors/{name}/health": "github",
    "/v1/cortex/agents/{name}/telemetry": "probe-agent",
    "/v1/entitlements/check/{feature}": "graph",
    "/v1/registry/{server_id:path}": "@modelcontextprotocol/server-filesystem",
    "/v1/runtime/blueprints/{blueprint_id}": "agent_bom_operator",
    "/v1/runtime/blueprints/{blueprint_id}/drift": "agent_bom_operator",
}

# Reviewed: templated operations not requested here, each with the reason.
REVIEWED_UNPROBED = {
    (
        "GET",
        "/v1/scorecard/{ecosystem}/{package:path}",
    ): "public OpenSSF Scorecard lookup keyed by package name; no tenant-owned state, and the request leaves the host",
    (
        "POST",
        "/v1/traces/connectors/{provider}/pull",
    ): "provider is a catalog key; the pull calls the provider's live API and stores under the caller's tenant",
    (
        "POST",
        "/v1/ticketing/tickets/{ticket_id}/sync",
    ): "a ticket only exists after a live ITSM create; ticket reads are tenant-scoped in TicketingStore tests",
    ("PUT", "/v1/integrations/issues/{mapping_id}/status"): "an issue mapping only exists after a live tracker create",
    ("PUT", "/v1/endpoint-connectors/devices/{device_id}/agent-binding"): "devices only arrive from a live EDR/MDM sync",
    (
        "POST",
        "/v1/posture/webhooks/outbox/{row_id}/retry",
    ): "integer outbox rows only exist after a failed live delivery; requeue filters by tenant_id in SQL",
    (
        "POST",
        "/v1/runtime/approval-queue/{item_id}/decision",
    ): "queue items are derived from blocked gateway spans in the trace explorer, not a stored record",
}


@pytest.fixture
def estate(tmp_path, monkeypatch, caplog) -> Iterator[Estate]:
    caplog.set_level(logging.DEBUG)
    # Sealing key and side-scan state assembled per test; nothing committed.
    monkeypatch.setenv("AGENT_BOM_CONNECTIONS_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("AGENT_BOM_SIDE_SCAN_STATE_DB", str(tmp_path / "side-scan.db"))
    monkeypatch.setattr(side_scan_lifecycle, "_default_side_scan_store", None)
    monkeypatch.setattr(runtime_event_store, "_RUNTIME_EVENT_STORE", None)
    monkeypatch.setattr(drift_incident_store, "_DRIFT_INCIDENT_STORE", None)
    # Connection create resolves the endpoint's DNS; the probe hosts are not real.
    monkeypatch.setattr(ticketing, "validate_url", lambda url, **_: None)
    yield build_estate(tmp_path, monkeypatch)


@pytest.fixture
def owned(estate: Estate) -> list[Owned]:
    return create_owned(estate)


def _url(template: str, params: dict[str, str], query: str = "") -> str:
    path = re.sub(r"\{([^}]+)\}", lambda match: params[match.group(1).split(":")[0]], template)
    return f"{path}?{query}" if query else path


def _secret_values(estate: Estate, resource: Owned) -> list[str]:
    return [estate.markers[TENANTS[0]], estate.canary, *resource.secrets]


def test_tenant_b_cannot_read_or_change_tenant_a_resources_by_id(estate: Estate, owned: list[Owned]) -> None:
    failures: list[str] = []
    probed = 0
    for resource in owned:
        before = estate.get(TENANTS[0], resource.readback)
        assert before.status_code == 200, (resource.kind, resource.readback, before.text[:300])
        for probe in resource.probes:
            url = _url(probe.template, resource.params, probe.query)
            if probe.method == "GET":
                own = estate.get(TENANTS[0], url)
                if own.status_code not in probe.owner_expect:
                    failures.append(f"{resource.kind}: owner GET {url} -> {own.status_code}, so the probe would be vacuous")
            response = estate.request(ATTACKER, probe.method, url, probe.body)
            probed += 1
            if response.status_code not in probe.expect:
                failures.append(f"{resource.kind}: {ATTACKER} {probe.method} {url} -> {response.status_code}: {response.text[:200]}")
            for value in _secret_values(estate, resource):
                if value and value in response.text:
                    failures.append(f"{resource.kind}: {ATTACKER} {probe.method} {url} response carries tenant A's {value[:10]}...")
        after = estate.get(TENANTS[0], resource.readback)
        if after.status_code != 200:
            failures.append(f"{resource.kind}: owner lost {resource.readback} after {ATTACKER}'s probes -> {after.status_code}")
    assert not failures, "\n".join(failures)
    assert probed >= 100, probed


def test_catalog_keyed_routes_never_carry_another_tenants_data(estate: Estate, owned: list[Owned]) -> None:
    for template, value in CATALOG_GETS.items():
        response = estate.get(ATTACKER, _url(template, {name: value for name in path_params(template)}))
        assert response.status_code < 500 or response.status_code == 503, (template, response.status_code, response.text[:300])
        assert estate.markers[TENANTS[0]] not in response.text, template
        assert estate.canary not in response.text, template


def test_probes_leave_no_tenant_a_secret_in_logs_or_tenant_b_audit(estate: Estate, owned: list[Owned], caplog) -> None:
    for resource in owned:
        for probe in resource.probes:
            estate.request(ATTACKER, probe.method, _url(probe.template, resource.params, probe.query), probe.body)
    assert not [r.getMessage() for r in caplog.records if estate.canary in r.getMessage()], "canary secret reached a log record"
    log = audit_log_mod.get_audit_log()
    attacker_view = repr(log.list_entries(tenant_id=ATTACKER, limit=10_000))
    assert estate.markers[TENANTS[0]] not in attacker_view
    assert estate.canary not in attacker_view
    owner_view = log.list_entries(tenant_id=TENANTS[0], limit=10_000)
    assert owner_view
    assert estate.canary not in repr(owner_view)
    for audit_path in ("/v1/audit", "/v1/audit/export"):
        body = estate.get(ATTACKER, audit_path).text
        assert estate.markers[TENANTS[0]] not in body and estate.canary not in body, audit_path


def test_every_templated_route_is_probed_or_reviewed(estate: Estate, owned: list[Owned]) -> None:
    probed = {(probe.method, probe.template) for resource in owned for probe in resource.probes}
    covered: dict[tuple[str, str], str] = {}
    uncovered: list[str] = []
    for method, template in operations():
        names = path_params(template)
        if not names:
            continue
        key = (method, template)
        if key in probed:
            covered[key] = "probed"
        elif method == "GET" and (template in GET_SKIPS or set(names) <= MATRIX_FILL_PARAMS):
            covered[key] = "matrix"
        elif method == "GET" and template in CATALOG_GETS:
            covered[key] = "catalog"
        elif key in REVIEWED_UNPROBED:
            covered[key] = "reviewed"
        else:
            uncovered.append(f"{method} {template}")
    assert not uncovered, "templated routes neither probed nor reviewed:\n" + "\n".join(uncovered)
    stale = [f"{m} {t}" for (m, t) in REVIEWED_UNPROBED if (m, t) not in covered or covered[(m, t)] != "reviewed"]
    stale += [t for t in CATALOG_GETS if covered.get(("GET", t)) != "catalog"]
    assert not stale, "reviewed entries that are no longer mounted or are now covered elsewhere:\n" + "\n".join(stale)
    seeded = {resource.kind for resource in owned} & set(SEEDED_THROUGH_STORE)
    assert seeded == set(SEEDED_THROUGH_STORE)
