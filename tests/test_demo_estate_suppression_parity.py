"""An approved exception suppresses one occurrence on every surface in the same read; revoke restores it.

REST findings, posture counts, the overview, the graph roll-up, MCP
``blast_radius`` and the attack-path queue all read the one suppression
source (the tenant's exception store, through the findings projection). A path
whose every finding occurrence is suppressed is not an open path: it stays in
the queue as evidence, marked suppressed, and is counted apart from the open
paths.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from tests._demo_estate_reads import _REQUESTS_CVE, _TENANT, _get, _mcp_blast, _open_rest_rows

_PYYAML = ("CVE-2020-14343", "pyyaml@5.3", "shell-runner-server")


@pytest.fixture()
def exception_store():
    from agent_bom.api import stores as api_stores
    from agent_bom.api.exception_store import InMemoryExceptionStore

    original = api_stores._exception_store
    store = InMemoryExceptionStore()
    api_stores.set_exception_store(store)
    try:
        yield store
    finally:
        api_stores.set_exception_store(original)


def _approve(store, vuln_id: str, package: str, server: str):
    from agent_bom.api.exception_store import ExceptionStatus, VulnException
    from agent_bom.api.suppression_approval import APPROVAL_VERSION

    now = datetime.now(timezone.utc)
    exc = VulnException(
        vuln_id=vuln_id,
        package_name=package,
        server_name=server,
        reason="accepted risk",
        requested_by="analyst",
        approved_by="reviewer",
        decided_by="reviewer",
        status=ExceptionStatus.APPROVED,
        approved_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(days=60)).isoformat(),
        approval_version=APPROVAL_VERSION,
        tenant_id=_TENANT,
    )
    store.put(exc, tenant_id=_TENANT)
    return exc


def _revoke(store, exc) -> None:
    from dataclasses import replace

    from agent_bom.api.exception_store import ExceptionStatus

    store.put(replace(exc, status=ExceptionStatus.REVOKED, revoked_at=datetime.now(timezone.utc).isoformat()), tenant_id=_TENANT)


def _counts(client: TestClient) -> dict[str, int]:
    counts = _get(client, "/v1/posture/counts")
    overview = _get(client, "/v1/overview")
    summary = _get(client, "/v1/graph/rollup", limit=500)["summary"]
    return {
        "findings": _get(client, "/v1/findings", limit=1)["total"],
        "posture": counts["total"],
        "overview": overview["finding_counts"]["total"],
        "rollup": summary["finding_occurrence_count"],
        "findings_issues": _get(client, "/v1/findings", limit=1, group_occurrences="true")["total"],
        "posture_issues": counts["issues"]["total"],
        "overview_issues": overview["issue_counts"]["total"],
        "rollup_issues": summary["issue_count"],
    }


def _assert_one_number(counts: dict[str, int]) -> None:
    occurrences = {counts[key] for key in ("findings", "posture", "overview", "rollup")}
    issues = {counts[key] for key in ("findings_issues", "posture_issues", "overview_issues", "rollup_issues")}
    assert len(occurrences) == 1, counts
    assert len(issues) == 1, counts


def _paths_targeting(client: TestClient, finding_ids: set[str]) -> list[dict]:
    paths: list[dict] = []
    params: dict[str, object] = {"limit": 1000}
    while True:
        page = _get(client, "/v1/graph/attack-paths", **params)
        paths.extend(path for path in page["attack_paths"] if set(path.get("finding_ids") or []) & finding_ids)
        if not page["pagination"].get("next_cursor"):
            return paths
        params = {"limit": 1000, "cursor": page["pagination"]["next_cursor"]}


def test_exception_reaches_every_surface_and_revoke_restores(demo_estate_client: TestClient, exception_store) -> None:
    client = demo_estate_client
    before = _counts(client)
    _assert_one_number(before)

    exc = _approve(exception_store, *_PYYAML)
    suppressed_ids = {
        row["id"]
        for row in _get(client, "/v1/findings", limit=1000, q=_PYYAML[0], status="all")["findings"]
        if row.get("suppressed") is True
    }
    assert len(suppressed_ids) == 1, suppressed_ids

    after = _counts(client)
    _assert_one_number(after)
    assert after["findings"] == before["findings"] - 1

    paths = _paths_targeting(client, suppressed_ids)
    assert paths, "precondition: the suppressed occurrence has attack paths"
    for path in paths:
        open_ids = set(path.get("finding_ids") or []) - suppressed_ids
        assert path.get("suppressed") is (not open_ids), path.get("finding_ids")
    queue = _get(client, "/v1/graph/attack-paths", limit=1)["count_metadata"]
    assert queue["suppressed_paths"] == sum(1 for path in paths if path["suppressed"]) > 0
    assert queue["open_paths"] == queue["total"] - queue["suppressed_paths"]
    assert queue["suppression_complete"] is True

    _revoke(exception_store, exc)
    assert _counts(client) == before
    assert not any(path.get("suppressed") for path in _paths_targeting(client, suppressed_ids))
    restored = _get(client, "/v1/graph/attack-paths", limit=1)["count_metadata"]
    assert restored["suppressed_paths"] == 0
    assert restored["open_paths"] == restored["total"]


def test_mcp_blast_radius_reports_only_open_occurrences(demo_estate_client: TestClient, exception_store) -> None:
    client = demo_estate_client
    before = _mcp_blast(_REQUESTS_CVE)
    open_before = _open_rest_rows(client, _REQUESTS_CVE)
    assert before["count"] == len(open_before) > 1

    package = str(open_before[0].get("package") or "")
    exc = _approve(exception_store, _REQUESTS_CVE, package, "*")
    suppressed = len([row for row in open_before if row.get("package") == package])

    after = _mcp_blast(_REQUESTS_CVE)
    open_after = _open_rest_rows(client, _REQUESTS_CVE)
    assert len(open_after) == len(open_before) - suppressed
    assert after["count"] == len(open_after)
    assert after["suppressed_count"] == suppressed
    assert {row["finding_id"] for row in after["blast_radii"]} == {row["id"] for row in open_after}

    _revoke(exception_store, exc)
    assert _mcp_blast(_REQUESTS_CVE)["count"] == len(open_before)
