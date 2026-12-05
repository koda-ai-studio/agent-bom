"""HTTP tenant-isolation matrix over the real app, real handlers and real API keys.

The two-tenant estate lives in ``tests/_tenant_estate.py``. Templated routes
whose ids this sweep cannot fill from the seeded evidence are covered by
``tests/api/test_http_tenant_isolation_by_id.py``.

Routes are enumerated from the mounted app, not hand-picked, so a new read or
write route joins the sweep without editing this file. Stores come from the
production SQLite startup path (``initialize_storage``) on a per-test database.
"""

from __future__ import annotations

import itertools
import logging
import re
from collections.abc import Iterator

import pytest
from starlette.testclient import TestClient

from agent_bom.api import audit_log as audit_log_mod
from agent_bom.api.route_policy import public_operation, required_role
from agent_bom.api.server import app
from tests._tenant_estate import ADVISORY, GET_SKIPS, MATRIX_FILL_PARAMS, TENANTS, Estate, build_estate, fill, operations

# POSTs that only read and are deliberately viewer-reachable (route_policy).
# Any other non-GET operation a viewer can reach must be reviewed here first.
VIEWER_READ_SHAPED_POSTS = {
    "/v1/audit/export/verify",
    "/v1/graph/compromise",
    "/v1/graph/consequences",
    "/v1/graph/query",
    "/v1/graph/should-i-deploy",
    "/v1/intel/daily-brief",
    "/v1/intel/match",
    "/v1/runtime/profiles/evaluate",
    "/v1/traces/attack-paths",
}

# Surfaces that must show the caller's own seeded evidence, so the no-leak
# assertions over them cannot pass vacuously on an empty response.
MUST_SHOW_OWN_EVIDENCE = (
    "/v1/agents",
    "/v1/findings",
    "/v1/graph",
    "/v1/graph/attack-paths",
    "/v1/inventory",
    "/v1/inventory/assets",
    "/v1/fleet",
)
MUST_SHOW_OWN_JOB = ("/v1/jobs", "/v1/audit", "/v1/audit/export")


@pytest.fixture
def estate(tmp_path, monkeypatch, caplog) -> Iterator[Estate]:
    caplog.set_level(logging.DEBUG)
    yield build_estate(tmp_path, monkeypatch)


def _fill_values(estate: Estate) -> dict[str, list[str]]:
    """Path parameter values from both tenants' seeded data, keyed by parameter name."""
    return {
        "job_id": [estate.job_ids[t] for t in TENANTS],
        "agent_id": [estate.fleet_ids[t] for t in TENANTS],
        "endpoint_id": [estate.endpoint_ids[t] for t in TENANTS],
        "agent_name": ["shared-agent"],
        "node_id": estate.node_ids["tenant-a"][:3] + estate.node_ids["tenant-b"][:3],
        "asset_id": estate.asset_ids["tenant-a"][:2] + estate.asset_ids["tenant-b"][:2],
        "advisory_id": [ADVISORY[t] for t in TENANTS],
        "tenant_id": list(TENANTS),
        "framework": ["owasp-llm"],
        "section": ["blast_radius"],
    }


def _read_targets(estate: Estate) -> tuple[list[str], list[str]]:
    """Concrete GET URLs to sweep, and templated routes with no seeded resource to fill."""
    fills = _fill_values(estate)
    urls: list[str] = []
    unfilled: list[str] = []
    for method, template in operations():
        if method != "GET" or template in GET_SKIPS:
            continue
        params = re.findall(r"\{([^}]+)\}", template)
        names = [param.split(":")[0] for param in params]
        if not all(name in fills for name in names):
            unfilled.append(template)
            continue
        for values in itertools.product(*(fills[name] for name in names)):
            url = template
            for param, value in zip(params, values):
                url = url.replace("{" + param + "}", value)
            urls.append(url)
    return urls, unfilled


def test_every_get_route_returns_only_the_callers_tenant(estate: Estate, caplog) -> None:
    leaks: list[str] = []
    server_errors: list[str] = []
    swept = 0
    urls, _unfilled = _read_targets(estate)
    for tenant in TENANTS:
        for url in urls:
            response = estate.get(tenant, url)
            swept += 1
            if response.status_code >= 500 and response.status_code != 503:
                server_errors.append(f"{tenant} GET {url} -> {response.status_code}: {response.text[:200]}")
            for value in estate.forbidden(tenant, url):
                if value in response.text:
                    leaks.append(f"{tenant} GET {url} -> {response.status_code} contains other tenant's {value!r}: {response.text[:300]}")
            if estate.canary in response.text:
                leaks.append(f"{tenant} GET {url} -> {response.status_code} echoes the canary secret")
        for path in MUST_SHOW_OWN_EVIDENCE:
            text = estate.get(tenant, path).text
            assert estate.markers[tenant] in text or ADVISORY[tenant] in text, f"{tenant} {path} lacks its own evidence"
        for path in MUST_SHOW_OWN_JOB:
            assert estate.job_ids[tenant] in estate.get(tenant, path).text, f"{tenant} {path} lacks its own job"
    assert swept > 2 * 200, swept
    assert not leaks, "\n".join(leaks)
    assert not server_errors, "\n".join(server_errors)
    logged = [record.getMessage() for record in caplog.records]
    assert not [message for message in logged if estate.canary in message], "canary secret reached a log record"


def test_core_surfaces_are_in_the_enumerated_sweep(estate: Estate) -> None:
    assert set(_fill_values(estate)) == MATRIX_FILL_PARAMS
    urls, unfilled = _read_targets(estate)
    swept = set(urls)
    for job in estate.job_ids.values():
        assert {f"/v1/scan/{job}", f"/v1/scan/{job}/graph-export", f"/v1/scan/{job}/vex", f"/v1/results/push/{job}"} <= swept
    for path in ("/v1/graph", "/v1/graph/attack-paths", "/v1/audit", "/v1/audit/export", "/v1/jobs", "/v1/fleet", "/v1/assets"):
        assert path in swept
    assert f"/v1/fleet/{estate.fleet_ids['tenant-b']}" in swept
    assert f"/v1/fleet/endpoints/{estate.endpoint_ids['tenant-b']}" in swept
    assert "/v1/tenant/tenant-b/data" in swept
    assert any(url.startswith("/v1/graph/node/") for url in swept)
    assert any(url.startswith("/v1/inventory/assets/") for url in swept)
    assert "/v1/scan/{job_id}" not in unfilled


def test_cross_tenant_reads_by_id_are_not_found(estate: Estate) -> None:
    other_job = estate.job_ids["tenant-b"]
    for path in (f"/v1/scan/{other_job}", f"/v1/scan/{other_job}/result", f"/v1/results/push/{other_job}"):
        assert estate.get("tenant-a", path).status_code in {403, 404}, path
    assert estate.get("tenant-a", f"/v1/fleet/{estate.fleet_ids['tenant-b']}").status_code in {403, 404}
    assert estate.get("tenant-a", "/v1/tenant/tenant-b/data").status_code in {403, 404}


def test_cross_tenant_writes_by_id_are_refused_and_change_nothing(estate: Estate) -> None:
    job_b = estate.job_ids["tenant-b"]
    fleet_b = estate.fleet_ids["tenant-b"]
    before_scan = estate.get("tenant-b", f"/v1/scan/{job_b}").json()
    before_fleet = estate.get("tenant-b", f"/v1/fleet/{fleet_b}").json()
    writes = [
        ("DELETE", f"/v1/scan/{job_b}", None),
        ("POST", f"/v1/scan/{job_b}/cancel", None),
        ("PUT", f"/v1/fleet/{fleet_b}/state", {"state": "decommissioned", "reason": "cross-tenant probe"}),
        ("POST", f"/v1/fleet/{fleet_b}/quarantine", None),
        ("PUT", f"/v1/fleet/{fleet_b}", {"owner": "cross-tenant-probe"}),
    ]
    for method, path, body in writes:
        response = estate.client.request(method, path, json=body, headers=estate.headers("tenant-a"))
        assert response.status_code in {403, 404}, (method, path, response.status_code, response.text[:200])
    after_scan = estate.get("tenant-b", f"/v1/scan/{job_b}")
    assert after_scan.status_code == 200
    assert after_scan.json()["status"] == before_scan["status"]
    after_fleet = estate.get("tenant-b", f"/v1/fleet/{fleet_b}").json()
    for key in ("lifecycle_state", "owner", "canonical_id"):
        assert after_fleet.get(key) == before_fleet.get(key), key
    assert ADVISORY["tenant-b"] in estate.get("tenant-b", "/v1/findings").text


def test_viewer_key_cannot_reach_any_write_route(estate: Estate) -> None:
    viewer_reachable: set[str] = set()
    allowed: list[str] = []
    checked = 0
    for method, template in operations():
        if method == "GET" or public_operation(method, template):
            continue
        if required_role(method, template) == "viewer":
            viewer_reachable.add(template)
            continue
        response = estate.client.request(method, fill(template), json={}, headers=estate.headers("viewer-a"))
        checked += 1
        if response.status_code != 403:
            allowed.append(f"{method} {template} -> {response.status_code}: {response.text[:200]}")
    assert checked > 150, checked
    assert not allowed, "\n".join(allowed)
    assert viewer_reachable == VIEWER_READ_SHAPED_POSTS


def test_anonymous_request_is_refused_on_every_protected_route(estate: Estate) -> None:
    public: list[str] = []
    refused: list[str] = []
    checked = 0
    anonymous = TestClient(app, raise_server_exceptions=False)
    for method, template in operations():
        if public_operation(method, template):
            public.append(f"{method} {template}")
            continue
        response = anonymous.request(method, fill(template), json={} if method != "GET" else None)
        checked += 1
        if response.status_code != 401:
            refused.append(f"{method} {template} -> {response.status_code}: {response.text[:200]}")
    assert checked > 400, checked
    assert not refused, "\n".join(refused)
    assert public, "the documented public allowlist is mounted"


def test_canary_secret_never_reaches_audit_records(estate: Estate) -> None:
    for tenant in TENANTS:
        for path in ("/v1/audit", "/v1/audit/export"):
            response = estate.get(tenant, path)
            assert response.status_code == 200, response.text
            assert estate.job_ids[tenant] in response.text
            assert estate.canary not in response.text
    entries = audit_log_mod.get_audit_log().list_entries(tenant_id="tenant-a")
    assert entries
    assert all(estate.canary not in repr(entry) for entry in entries)
