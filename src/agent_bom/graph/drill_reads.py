"""Reads served from stored drill scopes, over either backend's :class:`~agent_bom.db.graph_drill_scopes.DrillReader`.

Each returns ``None`` whenever the stored rows cannot give the load path's
exact answer, and the caller then takes the load path: no stored scope, a
missing node row, an excluded scope that is not a stored entry, or a
suppression naming a finding inside the scope (stored answers are unsuppressed).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Protocol

from agent_bom.core.severity import SEVERITY_RANK
from agent_bom.graph.drill_materialize import TOP_LEVEL
from agent_bom.graph.drill_stored import page_nodes, sibling_parent, stored_drill_payload, stored_node_aggregate_rows, stored_top_payload
from agent_bom.graph.node import UnifiedNode

FetchNodes = Callable[[set[str]], dict[str, UnifiedNode]]


class Reader(Protocol):
    tenant: str
    scan: str

    def rows(self, sql: str, params: Sequence[Any]) -> list[Any]:
        """Rows of one SQL read in the reader's tenant and scan."""

    def current_scope(self, parent_id: str) -> bool:
        """Whether this scope uses compatible roll-up semantics."""

    def head(self, parent_id: str) -> Any:
        """The stored scope row for ``parent_id``, or ``None``."""

    def page(self, parent_id: str, head: Any, *, offset: int, limit: int | None) -> dict[str, Any]:
        """One page of ``parent_id``'s stored children in drill order."""

    def entries(self, parent_id: str, child_ids: Sequence[str] | None = None) -> list[Any]:
        """Stored child entries of ``parent_id``, optionally only ``child_ids``."""

    def members(self, entries: Any, *, parent_index: int = -1) -> set[int]:
        """Node positions under ``entries``."""

    def suppressed_positions(self, suppressed: frozenset[str]) -> set[int]:
        """Node positions holding a suppressed finding."""

    def suppression_touches(self, suppressed: frozenset[str], scope: Callable[[], set[int]]) -> bool:
        """Whether a suppressed finding falls inside ``scope``."""

    def findings(self) -> tuple[dict[int, tuple[str, str, str]], list[tuple[int, int, str]]]:
        """The snapshot's finding rows and contributions."""


def read_drill(
    reader: Reader, fetch_nodes: FetchNodes, *, node_id: str, created_at: str, offset: int, limit: int | None, suppressed: frozenset[str]
) -> dict[str, Any] | None:
    """``drill_down`` with no filters."""
    head = reader.head(node_id) if node_id != TOP_LEVEL else None
    if head is None:
        return None
    if reader.suppression_touches(suppressed, lambda: reader.members(reader.entries(node_id), parent_index=int(head[5]))):
        return None
    page = reader.page(node_id, head, offset=offset, limit=limit)
    nodes = page_nodes(page["children"], fetch_nodes, node_id)
    if nodes is None:
        return None
    return stored_drill_payload(
        scan_id=reader.scan,
        tenant_id=reader.tenant,
        created_at=created_at,
        parent=nodes[node_id],
        page=page["children"],
        nodes=nodes,
        total=page["total"],
        edges=page["edges"],
        offset=offset,
        limit=limit,
        overlap=page["overlap"],
    )


def read_top_level(
    reader: Reader, fetch_nodes: FetchNodes, *, created_at: str, offset: int, limit: int | None, suppressed: frozenset[str]
) -> dict[str, Any] | None:
    """``rollup_view`` with no filters. Its summary counts the whole estate, so any matching suppression falls back."""
    head = reader.head(TOP_LEVEL)
    if head is None or (suppressed and reader.suppressed_positions(suppressed)):
        return None
    page = reader.page(TOP_LEVEL, head, offset=offset, limit=limit)
    nodes = page_nodes(page["children"], fetch_nodes)
    if nodes is None or page["overlap"] is None:
        return None
    return stored_top_payload(
        scan_id=reader.scan,
        tenant_id=reader.tenant,
        created_at=created_at,
        page=page["children"],
        nodes=nodes,
        total=page["total"],
        overlap=page["overlap"],
        extra=page["extra"],
        offset=max(0, offset),
        limit=limit,
    )


def read_node_aggregates(reader: Reader, fetch_nodes: FetchNodes, *, node_ids: list[str], suppressed: frozenset[str]) -> list[dict] | None:
    """``/graph/node-aggregates`` rows when every node is a stored child of one scope."""
    if not node_ids:
        return None
    marks = ", ".join("?" for _ in node_ids)
    rows = reader.rows(
        f"SELECT parent_id, child_id, aggregate, disclosure FROM graph_drill_children "  # nosec B608 - markers only
        f"WHERE tenant_id = ? AND scan_id = ? AND child_id IN ({marks})",
        node_ids,
    )
    parent = sibling_parent(node_ids, rows)
    if parent is None or not reader.current_scope(parent):
        return None
    if reader.suppression_touches(suppressed, lambda: reader.members(reader.entries(parent, node_ids))):
        return None
    return stored_node_aggregate_rows(node_ids, rows, parent, fetch_nodes(set(node_ids)))


def read_scope_findings(reader: Reader, *, node_id: str, excluded: Sequence[str], suppressed: frozenset[str]) -> list[dict] | None:
    """``ScopeIndex.findings(node_id, excluded)`` for a stored scope whose excluded scopes are its stored entries."""
    head = reader.head(node_id) if node_id != TOP_LEVEL else None
    if head is None:
        return None
    entries = {str(entry[0]): entry for entry in reader.entries(node_id)}
    if any(child not in entries for child in excluded):
        return None
    scope = reader.members(entries.values(), parent_index=int(head[5]))
    if suppressed and not reader.suppressed_positions(suppressed).isdisjoint(scope):
        return None
    nodes, contributions = reader.findings()
    whole, held = _contribution_index(contributions)
    groups = _issue_groups(scope, nodes, whole, held)
    dropped = {key for child in excluded for key in _issue_groups(reader.members([entries[child]]), nodes, whole, held)}
    rows = [{**row, "node_ids": sorted(row["node_ids"])} for key, row in groups.items() if key not in dropped]
    return sorted(rows, key=lambda row: (-SEVERITY_RANK.get(row["severity"], 0), row["issue_key"]))


def _contribution_index(contributions: list[tuple[int, int, str]]) -> tuple[dict[int, list[str]], dict[int, dict[int, list[str]]]]:
    whole: dict[int, list[str]] = {}
    held: dict[int, dict[int, list[str]]] = {}
    for finding, holder, key in contributions:
        if holder < 0:
            whole.setdefault(finding, []).append(key)
        else:
            keys = held.setdefault(finding, {}).setdefault(holder, [])
            if key:
                keys.append(key)
    return whole, held


def _issue_groups(
    scope: set[int], nodes: dict[int, tuple[str, str, str]], whole: dict[int, list[str]], held: dict[int, dict[int, list[str]]]
) -> dict[str, dict[str, Any]]:
    """``ScopeIndex._issue_groups``: findings in graph order, each contributing its in-scope holders' keys or its own."""
    groups: dict[str, dict[str, Any]] = {}
    for position in sorted(scope.intersection(nodes)):
        node_id, label, severity = nodes[position]
        holders = held.get(position, {})
        in_scope = [keys for holder, keys in holders.items() if holder in scope]
        keys = sorted({key for found in in_scope for key in found}) if in_scope else whole.get(position, [])
        for key in keys:
            row = groups.setdefault(key, {"issue_key": key, "label": label, "severity": severity, "node_ids": []})
            row["node_ids"].append(node_id)
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(row["severity"], 0):
                row["severity"] = severity
    return groups


__all__ = ["read_drill", "read_node_aggregates", "read_scope_findings", "read_top_level"]
