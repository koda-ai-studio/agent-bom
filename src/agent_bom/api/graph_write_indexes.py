"""The write-time read indexes a snapshot write carries, for the stores that keep them."""

from __future__ import annotations

from typing import Any

from agent_bom.graph.container import UnifiedGraph
from agent_bom.graph.drill_materialize import materialize_drill_scopes
from agent_bom.graph.snapshot_paths import prepare_snapshot_paths


def snapshot_index_kwargs(graph_store: Any, graph: UnifiedGraph) -> dict[str, Any]:
    """``save_graph_streaming`` kwargs for the path index and drill scopes the destination store keeps."""
    kwargs: dict[str, Any] = {}
    if getattr(graph_store, "stores_snapshot_paths", False) is True:
        kwargs["snapshot_paths"] = prepare_snapshot_paths(graph)
    if getattr(graph_store, "stores_drill_scopes", False) is True:
        kwargs["drill_scopes"] = materialize_drill_scopes(graph)
    return kwargs


__all__ = ["snapshot_index_kwargs"]
