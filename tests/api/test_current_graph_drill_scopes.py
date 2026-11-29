"""The default current-estate view serves large-scope drills from stored scopes, with the full-load answer."""

from __future__ import annotations

import pytest

from agent_bom.api.current_graph import CURRENT_PREFIX, CurrentGraphStore
from agent_bom.graph import EntityType, UnifiedGraph, UnifiedNode
from agent_bom.graph.rollup import ROLLUP_RELATIONSHIPS, drill_down
from tests.api import test_current_graph_estate as estate_helpers
from tests.api.test_scan_job_sla_history import job
from tests.test_graph_drill_scopes import BUDGET, generate_drill_estate

pytestmark = pytest.mark.graph_contract("warn")

estate = estate_helpers.estate
TENANT = "history-tenant"


@pytest.fixture(autouse=True)
def _small_budget(monkeypatch):
    from agent_bom import config

    monkeypatch.setattr(config, "GRAPH_ROLLUP_DRILLDOWN_SUBTREE_BUDGET", BUDGET)


def _record(estate, month: int, target: str, graph) -> None:
    jobs, graph_store = estate
    scan = job(month, tenant=TENANT, target=target, findings=[])
    scan.result.update(scan_id=scan.job_id, scan_run={"outcome": "complete"})
    graph.scan_id, graph.tenant_id, graph.created_at = scan.job_id, TENANT, scan.completed_at
    graph_store.save_graph(graph)
    jobs.put(scan)


def _assert_current_drills_match(store: CurrentGraphStore, nodes: list[str]) -> None:
    identity = store.snapshot_identity(tenant_id=TENANT, for_paging=True)[0]
    assert identity.startswith(CURRENT_PREFIX)
    full = store.load_graph(tenant_id=TENANT, scan_id=identity, relationship_types=ROLLUP_RELATIONSHIPS)
    for node_id in nodes:
        for offset, limit in ((0, None), (1, 2)):
            stored = store.stored_drill_down(tenant_id=TENANT, scan_id=identity, node_id=node_id, offset=offset, limit=limit)
            assert stored is not None, node_id
            assert stored == drill_down(full, node_id, offset=offset, limit=limit), (node_id, offset, limit)
    # The unpinned read resolves to the same projection.
    assert store.stored_drill_down(tenant_id=TENANT, node_id=nodes[0]) == drill_down(full, nodes[0])


def test_single_source_copy_carries_the_stored_scopes(estate, monkeypatch):
    from agent_bom.api import current_graph_copy

    copied: list[bool] = []
    original = current_graph_copy.copy_single_source

    def _spy(*args, **kwargs):
        copied.append(original(*args, **kwargs))
        return copied[-1]

    monkeypatch.setattr(current_graph_copy, "copy_single_source", _spy)
    _record(estate, 8, "repo-a", generate_drill_estate())
    store = CurrentGraphStore(estate[1], estate[0])
    _assert_current_drills_match(store, ["org-0", "acct-0", "acct-2"])
    assert copied == [True], "the single-source projection must take the SQL copy"


def test_multi_source_rewrite_materializes_the_stored_scopes(estate):
    _record(estate, 8, "repo-a", generate_drill_estate())
    other = UnifiedGraph()
    other.add_node(UnifiedNode(id="pkg-other", entity_type=EntityType.PACKAGE, label="pkg-other"))
    _record(estate, 9, "repo-b", other)
    store = CurrentGraphStore(estate[1], estate[0])
    _assert_current_drills_match(store, ["org-0", "acct-1"])
