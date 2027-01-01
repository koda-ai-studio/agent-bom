"""Serve a proven empty first node page without queuing a projection write."""

from fastapi import HTTPException, Response

from agent_bom.api.current_graph import CURRENT_PREFIX, CurrentGraphStore
from agent_bom.api.current_graph_promotion import coverage_entry
from agent_bom.api.graph_page_context import PageContext, node_page_context_limit
from agent_bom.api.graph_page_stack import StackContext
from agent_bom.api.graph_store_support import empty_snapshot_stats
from agent_bom.api.routes.graph_routes import _runtime
from agent_bom.api.routes.graph_routes.lean_view import GraphProjection
from agent_bom.api.routes.graph_routes.payloads import _encode_node_page
from agent_bom.graph import UnifiedGraph
from agent_bom.graph.analysis import analysis_status_map_from_dict, analysis_status_map_to_dict
from agent_bom.graph.ports import GraphStoreProtocol
from agent_bom.graph.snapshot_paths import prepare_snapshot_paths, stored_paths_current
from agent_bom.graph.util import _now_iso


async def require_latest_page(
    store: GraphStoreProtocol, tenant: str, limit: int, projection: GraphProjection, first: bool
) -> Response | None:
    """Keep the normal snapshot requirement for addressed, filtered or evidence-backed reads."""
    if first and isinstance(store, CurrentGraphStore):
        if identity := await _runtime._graph_store_call(store.empty_first_page_id, tenant):
            return await _runtime._graph_compute_call(_empty_page, tenant, identity, limit, projection)
    if not await _runtime._graph_store_call(store.latest_snapshot_id, tenant_id=tenant):
        raise HTTPException(status_code=503, detail="Graph snapshots not found. Run a scan first.")
    return None


def _empty_page(tenant: str, identity: str, limit: int, projection: GraphProjection) -> Response:
    # There is no scan time. Stamp the creation of this on-demand page,
    # just as a stored empty projection records its own build time.
    graph = UnifiedGraph(tenant_id=tenant, scan_id=identity, created_at=_now_iso())
    # Apply the same defaults for unrecorded analyses as the snapshot reader.
    graph.analysis_status = analysis_status_map_from_dict({})
    prepare_snapshot_paths(graph)
    generation = identity.removeprefix(CURRENT_PREFIX)
    stats = {
        **empty_snapshot_stats(),
        "analysis_status": analysis_status_map_to_dict(graph.analysis_status),
        "attack_path_count_basis": "queue_total" if stored_paths_current(graph.analysis_status) else "persisted_paths",
        "evidence_scope": "current_estate",
        "collection_coverage": coverage_entry([]),
        "snapshot_generation": generation,
    }
    return _encode_node_page(
        snapshot_stats=stats,
        total=0,
        paged_nodes=[],
        context=PageContext([], [], StackContext().summary(), [], node_page_context_limit(limit), 0),
        paged_edges=[],
        edges_truncated=False,
        next_cursor=None,
        offset=0,
        limit=limit,
        identity=(identity, generation),
        effective_scan_id=identity,
        tenant=tenant,
        created_at=graph.created_at,
        source_attack_paths=[],
        nodes_by_id={},
        cursor=None,
        projection=projection,
    )
