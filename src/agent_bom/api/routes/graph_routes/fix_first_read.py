"""Choose how the fix-first view is computed: the snapshot's fix-first index, else a whole-snapshot read."""

from __future__ import annotations

from typing import Any

from agent_bom.api.fix_first_index_view import fix_first_index_payload
from agent_bom.api.routes.graph_routes import _runtime
from agent_bom.api.routes.graph_routes.payloads import _fix_first_graph_view_payload
from agent_bom.cloud.runtime_graph_evidence import _enrich_loaded_graph_runtime_evidence


async def fix_first_view(
    graph_store: Any, tenant: str, scan_id: str, *, cve: str, package: str, agent: str, limit: int
) -> tuple[dict[str, Any], bool]:
    """``(payload, snapshot has nodes)``. A focus filter matches against every path's hop nodes, so it reads the whole snapshot."""
    if not (cve.strip() or package.strip() or agent.strip()):
        indexed = await _runtime._graph_compute_call(
            fix_first_index_payload,
            graph_store,
            tenant_id=tenant,
            scan_id=scan_id,
            limit=limit,
            enrich=_enrich_loaded_graph_runtime_evidence,
        )
        if indexed is not None:
            return indexed, bool(indexed["summary"]["node_count"])
    graph = await _runtime._load_graph_for_investigation(graph_store, scan_id=scan_id, tenant_id=tenant)
    payload = await _runtime._graph_compute_call(
        _fix_first_graph_view_payload, graph, cve=cve, package=package, agent=agent, limit=limit, graph_store=graph_store
    )
    return payload, bool(graph.nodes)


__all__ = ["fix_first_view"]
