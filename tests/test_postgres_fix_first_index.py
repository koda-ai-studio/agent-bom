"""The Postgres fix-first index answers like a whole-snapshot read, on a migration-owned schema.

Live tier: needs ``AGENT_BOM_POSTGRES_ADMIN_URL`` and ``AGENT_BOM_POSTGRES_URL``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from agent_bom.api.fix_first_index_view import fix_first_index_payload
from agent_bom.api.routes.graph_routes.payloads import _fix_first_graph_view_payload
from agent_bom.cloud.runtime_graph_evidence import _enrich_loaded_graph_runtime_evidence
from tests.api.test_graph_fix_first_index import SCAN, _demo_graph, _report_graph
from tests.test_postgres_migrated_graph_parity import migrated_fresh_database  # noqa: F401
from tests.test_postgres_migrated_graph_parity import pytestmark as pytestmark

TENANT = "default"


@pytest.fixture(autouse=True)
def _bound_tenant():
    from agent_bom.api.postgres_common import reset_current_tenant, set_current_tenant

    token = set_current_tenant(TENANT)
    yield
    reset_current_tenant(token)


def _json(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


@pytest.mark.parametrize("build", [_demo_graph, _report_graph], ids=["demo", "report"])
def test_postgres_index_matches_the_whole_snapshot_read(migrated_fresh_database, build):  # noqa: F811
    from agent_bom.api.postgres_graph import PostgresGraphStore

    store = PostgresGraphStore()
    store.save_graph(build())
    loaded = _enrich_loaded_graph_runtime_evidence(store.load_graph(scan_id=SCAN, tenant_id=TENANT), TENANT)
    for limit in (1, 8, 25):
        expected = _json(_fix_first_graph_view_payload(loaded, cve="", package="", agent="", limit=limit, graph_store=store))
        actual = fix_first_index_payload(store, tenant_id=TENANT, scan_id=SCAN, limit=limit, enrich=_enrich_loaded_graph_runtime_evidence)
        assert actual is not None
        assert _json(actual) == expected, limit
