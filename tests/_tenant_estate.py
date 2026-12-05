"""Two-tenant estate over the real app, real handlers and real API keys.

Shared by the HTTP tenant-isolation sweeps. Two tenants push same-named
evidence (agent, MCP server, package, fleet installation) through
``POST /v1/results/push`` and ``POST /v1/fleet/sync`` with tenant-scoped API
keys from the real key store. Only the marker string, advisory id and
server-minted ids differ, so any cross-tenant read shows up as the other
tenant's marker in a response body.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from agent_bom.api import audit_log as audit_log_mod
from agent_bom.api import stores
from agent_bom.api.auth import KeyStore, Role, create_api_key, set_key_store
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.idempotency_store import SQLiteIdempotencyStore
from agent_bom.api.server import app
from agent_bom.api.server_storage import initialize_storage

TENANTS = ("tenant-a", "tenant-b")
ADVISORY = {"tenant-a": "CVE-2026-71001", "tenant-b": "CVE-2026-72002"}

# Path parameters the matrix GET sweep fills from the seeded scan evidence.
MATRIX_FILL_PARAMS = frozenset(
    {"job_id", "agent_id", "endpoint_id", "agent_name", "node_id", "asset_id", "advisory_id", "tenant_id", "framework", "section"}
)

# Long-lived server-sent-event streams never complete inside a request/response
# sweep. The anonymous and viewer sweeps still cover them.
GET_SKIPS = {
    "/v1/gateway/feed/stream": "server-sent event stream never completes",
    "/v1/scan/{job_id}/stream": "server-sent event stream never completes",
}


def operations() -> list[tuple[str, str]]:
    """Every mounted ``/v1`` (method, path template), HEAD excluded."""
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:  # older FastAPI flattens included routers
        pairs = [(route.path, getattr(route, "methods", None)) for route in app.routes]
    else:
        pairs = [(ctx.path, getattr(ctx.route, "methods", None)) for ctx in iter_route_contexts(app.routes)]
    ops = {(method, path) for path, methods in pairs if path.startswith("/v1/") for method in methods or () if method != "HEAD"}
    return sorted(ops)


def path_params(template: str) -> list[str]:
    return [param.split(":")[0] for param in re.findall(r"\{([^}]+)\}", template)]


def fill(template: str, value: str = "probe") -> str:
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

    def request(self, who: str, method: str, path: str, body: object = None):
        return self.client.request(method, path, json=body, headers=self.headers(who))

    def forbidden(self, tenant: str, url: str) -> list[str]:
        """Strings of the *other* tenant that must never reach ``tenant``.

        An id the caller itself put in the URL may be echoed back in a 404.
        """
        other = TENANTS[1 - TENANTS.index(tenant)]
        values = [self.markers[other], ADVISORY[other], self.job_ids[other], self.fleet_ids[other]]
        return [value for value in values if value not in url]


def seed_payload(tenant: str, marker: str, canary: str) -> dict:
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


def build_estate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Estate:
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

    # Placeholder-shaped canary, assembled at runtime so no literal secret is committed.
    canary = "CANARY" + secrets.token_hex(12)
    estate = Estate(
        TestClient(app, raise_server_exceptions=False), canary, keys, {t: f"MARKER{t[-1].upper()}{secrets.token_hex(6)}" for t in TENANTS}
    )
    for tenant in TENANTS:
        body = seed_payload(tenant, estate.markers[tenant], canary)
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
    return estate
