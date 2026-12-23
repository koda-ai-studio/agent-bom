"""Common reads for the isolated suppression and shared estate suites."""

from __future__ import annotations

import asyncio
import json

from fastapi.testclient import TestClient

from tests._demo_estate_fixtures import VIEWER

_TENANT = "default"
REQUESTS_CVE = "CVE-2023-32681"


def _get(client: TestClient, path: str, **params: object) -> dict:
    response = client.get(path, headers=VIEWER, params=params)
    assert response.status_code == 200, (path, response.text[:400])
    return response.json()


def _mcp_blast(cve_id: str) -> dict:
    from agent_bom.api import stores as api_stores
    from agent_bom.api.scan_finding_read import persisted_finding_evidence
    from agent_bom.mcp_tools.analysis import blast_radius_impl

    async def no_local_scan():  # pragma: no cover - the persisted estate must answer
        raise AssertionError("blast_radius fell back to a local scan")

    raw = asyncio.run(
        blast_radius_impl(
            cve_id=cve_id,
            tenant_id=_TENANT,
            _validate_cve_id=lambda value: value,
            _run_scan_pipeline=no_local_scan,
            _truncate_response=lambda text: text,
            _get_persisted_evidence=persisted_finding_evidence,
            _get_graph_store=api_stores._get_graph_store,
        )
    )
    return json.loads(raw)


def _open_requests_rows(client: TestClient) -> list[dict]:
    page = _get(client, "/v1/findings", limit=1000, q=REQUESTS_CVE)
    return [row for row in page["findings"] if (row.get("cve_id") or row.get("vulnerability_id")) == REQUESTS_CVE]
