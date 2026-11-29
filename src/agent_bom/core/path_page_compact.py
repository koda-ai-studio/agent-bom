"""``view=compact`` for the attack-path queue: the same page with repeated records sent once.

Paths on one page share most of their hops, so the full page repeats each hop's
entity reference, hop receipt and relationship once per path that crosses it,
and repeats ranking factors and evidence summaries that only take a handful of
distinct values. The compact view sends each distinct record once in
``interned`` and gives each path integer indexes into those tables:

* ``hop_evidence_refs``: the path's ``hop_evidence`` (``interned.hop_evidence``).
* ``object_refs``: whole path fields such as ``ranking_factors`` (``interned.objects``).
* ``exposure_path_compact``: the ``exposure_path`` with ``sourceRef``,
  ``targetRef`` and ``hopRefs`` (``interned.entities``), ``relationshipRefs``
  (``interned.relationships``), either ``hopEvidenceRefs`` (``interned.hop_evidence``)
  or ``hopEvidenceExtraRefs`` (receipt ``i`` is the path's ``hop_evidence[i]``
  plus ``interned.objects[ref]``), ``objectRefs`` for whole fields, and
  ``derived`` naming fields that equal the path's own (``nodeIds`` = ``hops``,
  ``edgeIds`` = ``{edges[i]}:{hops[i]}:{hops[i+1]}`` and so on).

Edges drop the fields every edge on the page derives (``interned.edge_derived``:
``id`` = ``{relationship}:{source}:{target}``, ``source_id`` = ``source``,
``target_id`` = ``target``) and send ``evidence`` and ``provenance`` as
``object_refs``.

Each encoding is used only when it reproduces the value exactly, so expanding a
compact page returns exactly the full paths and edges.
"""

from __future__ import annotations

import json
from typing import Any, Literal

PathPageView = Literal["full", "compact"]
PATH_PAGE_VIEW_DESCRIPTION = (
    "``full`` (default) returns every record whole. ``compact`` returns the same paths and edges with each distinct "
    "hop entity, hop receipt, relationship and repeated evidence object sent once in ``interned``; each path carries "
    "``hop_evidence_refs``, ``object_refs`` and ``exposure_path_compact`` indexes into those tables instead of copies. "
    "Nodes take the graph page's canvas projection; /v1/graph/node/{node_id} returns the whole node. "
    "See the response schema for the encoding."
)

_TABLES = ("entities", "hop_evidence", "relationships", "objects")
_PATH_OBJECT_FIELDS = ("ranking_factors",)
_EXPOSURE_OBJECT_FIELDS = ("evidenceDimensions", "evidence", "provenance")
# ExposurePath field -> the path-record field it repeats.
_DERIVED_FIELDS = {"nodeIds": "hops", "summary": "summary", "reachabilityBasis": "reachability_basis", "findings": "finding_ids"}
# ExposurePath field -> (compact key, interned table, is_list).
_EXPOSURE_REFS = {
    "source": ("sourceRef", "entities", False),
    "target": ("targetRef", "entities", False),
    "hops": ("hopRefs", "entities", True),
    "relationships": ("relationshipRefs", "relationships", True),
    "hopEvidence": ("hopEvidenceRefs", "hop_evidence", True),
}
_EDGE_OBJECT_FIELDS = ("evidence", "provenance")
_EDGE_DERIVED_FIELDS = ("id", "source_id", "target_id")
_COMPACT_EXPOSURE_KEYS = {spec[0]: (field, spec[1], spec[2]) for field, spec in _EXPOSURE_REFS.items()}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


class _Interner:
    def __init__(self) -> None:
        self.tables: dict[str, list[Any]] = {name: [] for name in _TABLES}
        self._index: dict[str, dict[str, int]] = {name: {} for name in _TABLES}

    def ref(self, table: str, value: Any) -> int:
        key = _canonical(value)
        index = self._index[table].get(key)
        if index is None:
            index = len(self.tables[table])
            self._index[table][key] = index
            self.tables[table].append(value)
        return index


def _edge_ids(path: dict[str, Any]) -> list[str] | None:
    hops, edges = path.get("hops"), path.get("edges")
    if not isinstance(hops, list) or not isinstance(edges, list):
        return None
    return [f"{edge}:{source}:{target}" for edge, source, target in zip(edges, hops, hops[1:], strict=False)]


def _receipt_extras(receipts: Any, path: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Per-hop keys an exposure receipt adds to the path receipt, or None when it is not such an extension."""
    base = path.get("hop_evidence")
    if not isinstance(receipts, list) or not isinstance(base, list) or len(receipts) != len(base):
        return None
    extras = []
    for receipt, path_receipt in zip(receipts, base, strict=True):
        if not isinstance(receipt, dict) or not isinstance(path_receipt, dict):
            return None
        if any(key not in receipt or _canonical(receipt[key]) != _canonical(value) for key, value in path_receipt.items()):
            return None
        extras.append({key: value for key, value in receipt.items() if key not in path_receipt})
    return extras


def _derived_edge_value(field: str, edge: dict[str, Any]) -> Any:
    if field == "id":
        return f"{edge.get('relationship')}:{edge.get('source')}:{edge.get('target')}"
    return edge.get("source" if field == "source_id" else "target")


def _edge_derived_fields(edges: list[Any]) -> list[str]:
    """Fields every edge on the page carries with exactly the derived value."""
    return [
        field
        for field in _EDGE_DERIVED_FIELDS
        if edges
        and all(
            isinstance(edge, dict) and field in edge and _canonical(edge[field]) == _canonical(_derived_edge_value(field, edge))
            for edge in edges
        )
    ]


def _compact_edges(edges: list[Any], interner: _Interner) -> tuple[list[Any], list[str]]:
    derived = _edge_derived_fields(edges)
    compact_edges: list[Any] = []
    for edge in edges:
        if not isinstance(edge, dict):
            compact_edges.append(edge)
            continue
        compact: dict[str, Any] = {}
        object_refs: dict[str, int] = {}
        for key, value in edge.items():
            if key in derived:
                continue
            if key in _EDGE_OBJECT_FIELDS and isinstance(value, dict):
                object_refs[key] = interner.ref("objects", value)
            else:
                compact[key] = value
        compact["object_refs"] = object_refs
        compact_edges.append(compact)
    return compact_edges, derived


def _expand_edges(edges: list[Any], derived: list[str], tables: dict[str, Any]) -> list[Any]:
    expanded_edges: list[Any] = []
    for compact in edges:
        if not isinstance(compact, dict):
            expanded_edges.append(compact)
            continue
        edge = {key: value for key, value in compact.items() if key != "object_refs"}
        for field, index in (compact.get("object_refs") or {}).items():
            edge[field] = tables["objects"][index]
        for field in derived:
            edge[field] = _derived_edge_value(field, edge)
        expanded_edges.append(edge)
    return expanded_edges


def _is_derived(field: str, value: Any, path: dict[str, Any]) -> bool:
    if field == "edgeIds":
        expected = _edge_ids(path)
        return expected is not None and _canonical(expected) == _canonical(value)
    twin = _DERIVED_FIELDS.get(field)
    return twin is not None and twin in path and _canonical(path[twin]) == _canonical(value)


def _compact_exposure(exposure: dict[str, Any], path: dict[str, Any], interner: _Interner) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    derived: list[str] = []
    object_refs: dict[str, int] = {}
    for key, value in exposure.items():
        if _is_derived(key, value, path):
            derived.append(key)
            continue
        if key == "hopEvidence" and (extras := _receipt_extras(value, path)) is not None:
            compact["hopEvidenceExtraRefs"] = [interner.ref("objects", extra) for extra in extras]
            continue
        ref = _EXPOSURE_REFS.get(key)
        if ref is not None and (isinstance(value, list) if ref[2] else isinstance(value, dict)):
            compact_key, table, is_list = ref
            compact[compact_key] = [interner.ref(table, item) for item in value] if is_list else interner.ref(table, value)
            continue
        if key in _EXPOSURE_OBJECT_FIELDS and isinstance(value, dict):
            object_refs[key] = interner.ref("objects", value)
            continue
        compact[key] = value
    compact["objectRefs"] = object_refs
    compact["derived"] = derived
    return compact


def compact_attack_path_page(page: dict[str, Any]) -> dict[str, Any]:
    """Return ``page`` in the compact view; ``page`` itself is not modified."""
    interner = _Interner()
    paths = []
    for path in page.get("attack_paths") or []:
        compact_path: dict[str, Any] = {}
        object_refs: dict[str, int] = {}
        for key, value in path.items():
            if key == "hop_evidence" and isinstance(value, list):
                compact_path["hop_evidence_refs"] = [interner.ref("hop_evidence", item) for item in value]
            elif key == "exposure_path" and isinstance(value, dict):
                compact_path["exposure_path_compact"] = _compact_exposure(value, path, interner)
            elif key in _PATH_OBJECT_FIELDS and isinstance(value, dict):
                object_refs[key] = interner.ref("objects", value)
            else:
                compact_path[key] = value
        compact_path["object_refs"] = object_refs
        paths.append(compact_path)
    compact_page = {**page, "attack_paths": paths, "view": "compact"}
    edges = page.get("edges")
    edge_derived: list[str] = []
    if isinstance(edges, list):
        compact_page["edges"], edge_derived = _compact_edges(edges, interner)
    compact_page["interned"] = {**interner.tables, "edge_derived": edge_derived}
    return compact_page


def _expand_exposure(compact: dict[str, Any], path: dict[str, Any], tables: dict[str, Any]) -> dict[str, Any]:
    exposure: dict[str, Any] = {}
    for key, value in compact.items():
        if key in ("derived", "objectRefs"):
            continue
        if key == "hopEvidenceExtraRefs":
            exposure["hopEvidence"] = [
                {**receipt, **tables["objects"][index]} for receipt, index in zip(path["hop_evidence"], value, strict=True)
            ]
            continue
        spec = _COMPACT_EXPOSURE_KEYS.get(key)
        if spec is None:
            exposure[key] = value
            continue
        field, table, is_list = spec
        exposure[field] = [tables[table][index] for index in value] if is_list else tables[table][value]
    for field, index in (compact.get("objectRefs") or {}).items():
        exposure[field] = tables["objects"][index]
    for field in compact.get("derived") or []:
        exposure[field] = _edge_ids(path) if field == "edgeIds" else path[_DERIVED_FIELDS[field]]
    return exposure


def expand_compact_attack_path_page(page: dict[str, Any]) -> dict[str, Any]:
    """Return the full-view page a compact page encodes; a full page comes back unchanged."""
    if page.get("view") != "compact":
        return page
    tables = page.get("interned") or {}
    paths = []
    for compact_path in page.get("attack_paths") or []:
        path = {
            key: value for key, value in compact_path.items() if key not in ("hop_evidence_refs", "exposure_path_compact", "object_refs")
        }
        if "hop_evidence_refs" in compact_path:
            path["hop_evidence"] = [tables["hop_evidence"][index] for index in compact_path["hop_evidence_refs"]]
        for field, index in (compact_path.get("object_refs") or {}).items():
            path[field] = tables["objects"][index]
        if "exposure_path_compact" in compact_path:
            path["exposure_path"] = _expand_exposure(compact_path["exposure_path_compact"], path, tables)
        paths.append(path)
    expanded = {key: value for key, value in page.items() if key not in ("view", "interned")}
    expanded["attack_paths"] = paths
    if isinstance(page.get("edges"), list):
        expanded["edges"] = _expand_edges(page["edges"], list(tables.get("edge_derived") or []), tables)
    return expanded
