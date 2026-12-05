"""HTTP tenant-isolation matrix over the real app, real handlers and real API keys.

Two tenants push same-named evidence (agent, MCP server, package, fleet
installation) through ``POST /v1/results/push`` and ``POST /v1/fleet/sync``
with tenant-scoped API keys from the real key store. Only the marker string,
advisory id and server-minted ids differ, so any cross-tenant read shows up as
the other tenant's marker in a response body.

Routes are enumerated from the mounted app, not hand-picked, so a new read or
write route joins the sweep without editing this file. Stores come from the
production SQLite startup path (``initialize_storage``) on a per-test database.
"""

from __future__ import annotations

import itertools
import logging
import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
from starlette.testclient import TestClient

from agent_bom.api import audit_log as audit_log_mod
from agent_bom.api import stores
from agent_bom.api.auth import KeyStore, Role, create_api_key, set_key_store
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.idempotency_store import SQLiteIdempotencyStore
from agent_bom.api.route_policy import public_operation, required_role
from agent_bom.api.server import app
from agent_bom.api.server_storage import initialize_storage

TENANTS = ("tenant-a", "tenant-b")
ADVISORY = {"tenant-a": "CVE-2026-71001", "tenant-b": "CVE-2026-72002"}

# Long-lived server-sent-event streams never complete inside a request/response
# sweep. The anonymous and viewer sweeps below still cover them.
GET_SKIPS = {
    "/v1/gateway/feed/stream": "server-sent event stream never completes",
    "/v1/scan/{job_id}/stream": "server-sent event stream never completes",
}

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


def _operations() -> list[tuple[str, str]]:
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:  # older FastAPI flattens included routers
        pairs = [(route.path, getattr(route, "methods", None)) for route in app.routes]
    else:
        pairs = [(ctx.path, getattr(ctx.route, "methods", None)) for ctx in iter_route_contexts(app.routes)]
    ops = {(method, path) for path, methods in pairs if path.startswith("/v1/") for method in methods or () if method != "HEAD"}
    return sorted(ops)


def _fill(template: str, value: str = "probe") -> str:
    return re.sub(r"\{[^}]+\}", value, template)


@dataclass
class Estate:
    client: TestClient
    canary: str
    keys: dict[str, str]
    markers: dict[str, str]
    job_ids: dict[str, str] = field(default_factory=dict)
    fleet_ids: dict[str, str] = field(default_factory=dict)
    node_ids: dict[str, list[str]] = field(default_factory=dict)
    asset_ids: dict[str, list[str]] = field(default_factory=dict)
    endpoint_ids: dict[str, str] = field(default_factory=dict)

    def headers(self, who: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.keys[who]}"}

    def get(self, who: str, path: str):
        return self.client.get(path, headers=self.headers(who))

    def forbidden(self, tenant: str, url: str) -> list[str]:
        """Strings of the *other* tenant that must never reach ``tenant``.

        An id the caller itself put in the URL may be echoed back in a 404.
        """
        other = TENANTS[1 - TENANTS.index(tenant)]
        values = [self.markers[other], ADVISORY[other], self.job_ids[other], self.fleet_ids[other]]
        return [value for value in values if value not in url]


def _payload(tenant: str, marker: str, canary: str) -> dict:
    return {
        "source_id": "runner",
        "target_scope": "v1:" + "a" * 64,
        "idempotency_key": "seed",
        "endpoint_inventory": {
            "schema_version": "1",
            "platform": {"system": "Linux", "release": "6", "machine": "x86_64"},
            "privacy": {},
            "collectors": [{"name": "processes", "status": "complete", "item_count": 1, "message": ""}],
        },
        "agents": [
            {
                "name": "shared-agent",
                "canonical_id": "shared-installation",
                "type": "custom",
                "agent_type": "custom",
                "owner": marker,
                "config_path": f"/srv/{marker}/agent.json",
                "mcp_servers": [
                    {
                        "name": "shared-server",
                        "command": "node",
                        "args": [f"--tag={marker}"],
                        "env": {"SERVICE_TOKEN": canary},
                        "packages": [
                            {
                                "name": "shared-pkg",
                                "version": "1.0.0",
                                "ecosystem": "npm",
                                "vulnerabilities": [{"id": ADVISORY[tenant], "severity": "critical", "summary": marker}],
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _node_ids(body: dict) -> list[str]:
    return sorted({str(node["id"]) for node in body.get("nodes", []) if isinstance(node, dict) and node.get("id")})


def _asset_ids(body: dict) -> list[str]:
    rows = body.get("assets") or body.get("items") or []
    return sorted(
        {str(row.get("asset_id") or row.get("id")) for row in rows if isinstance(row, dict) and (row.get("asset_id") or row.get("id"))}
    )


@pytest.fixture
def estate(tmp_path, monkeypatch, caplog) -> Iterator[Estate]:
    for name in ("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", "AGENT_BOM_API_KEY", "AGENT_BOM_TRUST_PROXY_AUTH", "AGENT_BOM_OIDC_ISSUER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENT_BOM_DB", str(tmp_path / "control-plane.db"))
    for name in ("_store", "_fleet_store", "_policy_store", "_source_store", "_credential_ref_store", "_trend_store", "_schedule_store"):
        monkeypatch.setattr(stores, name, None)
    monkeypatch.setattr(stores, "_graph_store", SQLiteGraphStore(tmp_path / "graph.db"))
    monkeypatch.setattr(stores, "_idempotency_store", SQLiteIdempotencyStore(tmp_path / "idempotency.db"))
    monkeypatch.setattr(audit_log_mod, "_audit_log", None)
    initialize_storage()

    key_store = KeyStore()
    keys: dict[str, str] = {}
    for who, role, tenant in (
        ("tenant-a", Role.ADMIN, "tenant-a"),
        ("tenant-b", Role.ADMIN, "tenant-b"),
        ("viewer-a", Role.VIEWER, "tenant-a"),
    ):
        raw, record = create_api_key(f"{who}-key", role, tenant_id=tenant)
        key_store.add(record)
        keys[who] = raw
    set_key_store(key_store)

    caplog.set_level(logging.DEBUG)
    # Placeholder-shaped canary, assembled at runtime so no literal secret is committed.
    canary = "CANARY" + secrets.token_hex(12)
    estate = Estate(
        TestClient(app, raise_server_exceptions=False), canary, keys, {t: f"MARKER{t[-1].upper()}{secrets.token_hex(6)}" for t in TENANTS}
    )
    for tenant in TENANTS:
        body = _payload(tenant, estate.markers[tenant], canary)
        pushed = estate.client.post("/v1/results/push", json=body, headers=estate.headers(tenant))
        assert pushed.status_code == 201, pushed.text
        estate.job_ids[tenant] = pushed.json()["job_id"]
        synced = estate.client.post("/v1/fleet/sync", json=body, headers=estate.headers(tenant))
        assert synced.status_code == 200, synced.text
    for tenant in TENANTS:
        fleet = estate.get(tenant, "/v1/fleet").json()["agents"]
        assert len(fleet) == 1, fleet
        estate.fleet_ids[tenant] = fleet[0]["agent_id"]
        endpoints = estate.get(tenant, "/v1/fleet/endpoints").json()["endpoints"]
        assert len(endpoints) == 1, endpoints
        estate.endpoint_ids[tenant] = endpoints[0]["endpoint_id"]
        estate.node_ids[tenant] = _node_ids(estate.get(tenant, "/v1/graph").json())
        estate.asset_ids[tenant] = _asset_ids(estate.get(tenant, "/v1/inventory/assets").json())
        assert estate.node_ids[tenant] and estate.asset_ids[tenant], tenant
    # Same canonical installation, but fleet ids are minted per tenant; the
    # endpoint id is the shared source id, so both tenants hold "runner".
    assert estate.fleet_ids["tenant-a"] != estate.fleet_ids["tenant-b"]
    assert estate.endpoint_ids["tenant-a"] == estate.endpoint_ids["tenant-b"]
    yield estate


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
    for method, template in _operations():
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
    for method, template in _operations():
        if method == "GET" or public_operation(method, template):
            continue
        if required_role(method, template) == "viewer":
            viewer_reachable.add(template)
            continue
        response = estate.client.request(method, _fill(template), json={}, headers=estate.headers("viewer-a"))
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
    for method, template in _operations():
        if public_operation(method, template):
            public.append(f"{method} {template}")
            continue
        response = anonymous.request(method, _fill(template), json={} if method != "GET" else None)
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
