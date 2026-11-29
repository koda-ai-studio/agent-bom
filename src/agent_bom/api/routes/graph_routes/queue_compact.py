"""``view=compact`` for the attack-path queue routes.

Paths and edges are encoded losslessly by ``agent_bom.core.path_page_compact``.
Nodes take the graph page's canvas projection: the fields it drops are read by
no module of the graph or investigation pages (guarded by
``tests/api/test_graph_canvas_view.py``), and a node selection refetches the
whole record from ``/v1/graph/node/{id}``.
"""

from __future__ import annotations

from typing import Any

from agent_bom.api.routes.graph_routes.canvas_view import _canvas_node
from agent_bom.core.path_page_compact import compact_attack_path_page


def compact_queue_page(payload: dict[str, Any]) -> dict[str, Any]:
    """The queue page in the compact view; ``payload`` itself is not modified."""
    page = compact_attack_path_page(payload)
    page["nodes"] = [_canvas_node(node) if isinstance(node, dict) else node for node in payload.get("nodes") or []]
    page["interned"]["node_projection"] = "canvas"
    return page
