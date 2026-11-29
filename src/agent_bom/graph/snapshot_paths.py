"""Attack paths materialized once per graph snapshot.

Persistence derives the complete investigation path set (fusion, governance,
credential and component chains) in the same unit as the snapshot write and
stores it in ``graph_attack_paths``. Reads use those rows only when the
snapshot's ``analysis_status["paths"]`` records the current
:data:`DERIVATION_VERSION`; anything else derives on read, so older snapshots
keep their exact behaviour.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from agent_bom.core.severity import severity_rank
from agent_bom.graph.analysis import (
    GraphAnalysisState,
    GraphAnalysisStatus,
    analysis_status_map_from_dict,
    analysis_status_map_to_dict,
)
from agent_bom.graph.attack_path_queue_rank import (
    attack_path_rank_key,
    path_has_credential,
    path_hop_count,
    path_is_kev,
    path_severity,
    source_entity_type,
)
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.fix_first_index import FixFirstOrder, fix_first_order
from agent_bom.graph.path_derivation import _derived_attack_paths
from agent_bom.graph.path_vendors import node_vendor

logger = logging.getLogger(__name__)

# Bump whenever derived paths, their order/fields, or the stored queue rank/facets can change for the same snapshot.
DERIVATION_VERSION = 7
PATHS_ANALYSIS_KEY = "paths"
MAX_RISK_KEY = "max_composite_risk"

SNAPSHOT_PATH_COLUMNS = (
    "tenant_id",
    "scan_id",
    "snapshot_generation",
    "path_key",
    "path_kind",
    "derivation_version",
    "rank_index",
    "source_node",
    "target_node",
    "hop_count",
    "composite_risk",
    "queue_rank",
    "severity_rank",
    "has_credential",
    "source_type",
    "source_vendor",
    "target_vendor",
    "path_json",
    "computed_at",
    "is_kev",
    "fix_first_rank",
    "presentation_index",
    "target_crown_jewel",
    "remediation_binding",
)


@dataclass(frozen=True, slots=True)
class SnapshotPath:
    path_key: str
    path_kind: str
    rank_index: int
    path: AttackPath
    # Attack-path queue order and filter facets, fixed at persist so a queue
    # page is an indexed read instead of re-ranking every stored path.
    queue_rank: int = 0
    severity_rank: int = 0
    has_credential: bool = False
    source_type: str = ""
    # Vendor recorded on the path's own source and target nodes ('' when none).
    source_vendor: str = ""
    target_vendor: str = ""
    # A finding hop is known-exploited (``path_is_kev`` over the snapshot's nodes): the KEV queue facet.
    is_kev: bool = False
    # Fix-first view order, fixed at persist (see :mod:`agent_bom.graph.fix_first_index`).
    fix_first_rank: int = 0
    presentation_index: int = 0
    target_crown_jewel: bool = False
    remediation_binding: str = ""


def path_identity(path: AttackPath) -> str:
    """Stable identity of one path: its ordered hops and edge relationships."""
    payload = json.dumps([list(path.hops), list(path.edges)], separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:40]


def occurrence_path_keys(paths: Iterable[AttackPath]) -> Iterator[tuple[str, AttackPath]]:
    """Key each path by :func:`path_identity`; repeats of a chain get ``:<ordinal>``."""
    occurrences: dict[str, int] = {}
    for path in paths:
        identity = path_identity(path)
        ordinal = occurrences.get(identity, 0)
        occurrences[identity] = ordinal + 1
        yield (identity if ordinal == 0 else f"{identity}:{ordinal}"), path


def _detached_copy(path: AttackPath) -> AttackPath:
    return AttackPath.from_dict(path.to_dict())


def derived_attack_paths_with_kinds(graph: UnifiedGraph) -> list[tuple[AttackPath, str]]:
    """Ranked served paths tagged fusion/governance/credential/component."""
    kinds: dict[int, str] = {}
    return [(path, kinds.get(id(path), "component")) for path in _derived_attack_paths(graph, kinds=kinds)]


def materialize_snapshot_paths(graph: UnifiedGraph) -> list[SnapshotPath]:
    """The snapshot's stored path rows; see :func:`_materialize`."""
    return _materialize(graph)[0]


def _materialize(graph: UnifiedGraph) -> tuple[list[SnapshotPath], FixFirstOrder]:
    """Rows plus the fix-first order recorded in the paths status.

    Derive the snapshot's full ranked path set without mutating its fusion rows.

    Derivation adjusts persisted fusion paths in place (reachability, capped
    risk), so it runs over detached copies: the legacy ``attack_paths`` rows
    written in the same save stay byte-identical to what fusion produced.
    Identical hop/edge chains that occur more than once keep every occurrence
    under an ordinal-suffixed key.
    """
    original_paths, original_status = graph.attack_paths, graph.analysis_status
    graph.attack_paths = [_detached_copy(path) for path in original_paths]
    # Derive against the analysis status exactly as a reader will load it.
    loaded_status = analysis_status_map_from_dict(analysis_status_map_to_dict(original_status))
    graph.analysis_status = dict(loaded_status)
    try:
        tagged = derived_attack_paths_with_kinds(graph)
        # Keep analyzer receipts the derivation stamps (e.g. credential reach) so
        # a stored-index read reports the same status a read-time derive would.
        for name, status in graph.analysis_status.items():
            if loaded_status.get(name) != status:
                original_status[name] = status
    finally:
        graph.attack_paths, graph.analysis_status = original_paths, original_status
    nodes = graph.nodes
    fix_first = fix_first_order(graph, [path for path, _ in tagged])
    queue_order = sorted(range(len(tagged)), key=lambda index: attack_path_rank_key(tagged[index][0], nodes))
    queue_rank = {index: position for position, index in enumerate(queue_order)}
    rows: list[SnapshotPath] = []
    keys = occurrence_path_keys(path for path, _ in tagged)
    for rank_index, ((key, path), (_, kind)) in enumerate(zip(keys, tagged)):
        rows.append(
            SnapshotPath(
                key,
                kind,
                rank_index,
                path,
                queue_rank=queue_rank[rank_index],
                severity_rank=severity_rank(path_severity(path, nodes)),
                has_credential=path_has_credential(path, nodes),
                source_type=source_entity_type(path, nodes),
                source_vendor=node_vendor(nodes.get(path.hops[0] if path.hops else path.source)),
                target_vendor=node_vendor(nodes.get(path.hops[-1] if path.hops else path.target)),
                is_kev=path_is_kev(path, nodes),
                fix_first_rank=fix_first.rank[rank_index],
                presentation_index=fix_first.presentation_index[rank_index],
                target_crown_jewel=fix_first.target_crown_jewel[rank_index],
                remediation_binding=fix_first.remediation_binding[rank_index],
            )
        )
    return rows, fix_first


def paths_analysis_status(
    count: int, *, fix_first: FixFirstOrder | None = None, max_composite_risk: float | None = None
) -> GraphAnalysisStatus:
    """Complete path index; ``fix_first`` also records that its rows carry the fix-first order.

    ``max_composite_risk`` is the highest stored row's risk, so the node page's path summary needs no aggregate.
    """
    observed: dict[str, Any] = {"version": DERIVATION_VERSION, "count": count}
    if max_composite_risk is not None:
        observed[MAX_RISK_KEY] = max_composite_risk
    if fix_first is not None:
        observed.update(fix_first.observed())
    return GraphAnalysisStatus(status=GraphAnalysisState.COMPLETE, observed=observed)


def stored_path_count(analysis_status: Mapping[str, Any] | None) -> int | None:
    """The path rows a current index stored, as stamped when they were written; None when it must be counted."""
    status = (analysis_status or {}).get(PATHS_ANALYSIS_KEY)
    observed = (
        status.observed
        if isinstance(status, GraphAnalysisStatus)
        else (status or {}).get("observed")
        if isinstance(status, Mapping)
        else None
    )
    count = (observed or {}).get("count")
    return count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else None


def stored_path_summary(analysis_status: Mapping[str, Any] | None) -> tuple[int, float] | None:
    """``(rows, highest composite risk)`` stamped when a current index was written; None when it must be aggregated."""
    if not stored_paths_current(analysis_status):
        return None
    count = stored_path_count(analysis_status)
    status = (analysis_status or {}).get(PATHS_ANALYSIS_KEY)
    observed = status.observed if isinstance(status, GraphAnalysisStatus) else (status or {}).get("observed") or {}
    top = observed.get(MAX_RISK_KEY)
    if count is None or isinstance(top, bool) or not isinstance(top, (int, float)):
        return None
    return count, float(top)


def failed_paths_analysis_status() -> GraphAnalysisStatus:
    return GraphAnalysisStatus(status=GraphAnalysisState.FAILED, reason_codes=("analysis_error",))


def prepare_snapshot_paths(graph: UnifiedGraph) -> list[SnapshotPath]:
    """Materialize paths and stamp ``analysis_status``; a failure only disables the index."""
    try:
        rows, fix_first = _materialize(graph)
    except Exception:  # noqa: BLE001 — reads fall back to derive-on-read
        logger.warning("snapshot path materialization failed: analysis_error")
        graph.analysis_status[PATHS_ANALYSIS_KEY] = failed_paths_analysis_status()
        return []
    top = max((float(row.path.composite_risk or 0.0) for row in rows), default=0.0)
    graph.analysis_status[PATHS_ANALYSIS_KEY] = paths_analysis_status(len(rows), fix_first=fix_first, max_composite_risk=top)
    return rows


def stored_paths_current(analysis_status: Mapping[str, Any] | None) -> bool:
    """Whether the snapshot's stored path rows match this runtime's derivation."""
    status = (analysis_status or {}).get(PATHS_ANALYSIS_KEY)
    if isinstance(status, GraphAnalysisStatus):
        state, observed = status.status.value, status.observed
    elif isinstance(status, Mapping):
        state, observed = str(status.get("status") or ""), status.get("observed") or {}
    else:
        return False
    return state == GraphAnalysisState.COMPLETE.value and observed.get("version") == DERIVATION_VERSION


def snapshot_path_rows(rows: Iterable[SnapshotPath], *, tenant: str, scan: str, generation: str, now: str) -> Iterator[tuple[Any, ...]]:
    for row in rows:
        payload = row.path.to_dict()
        payload.pop("mitre_technique_ids", None)
        yield (
            tenant,
            scan,
            generation,
            row.path_key,
            row.path_kind,
            DERIVATION_VERSION,
            row.rank_index,
            row.path.source,
            row.path.target,
            path_hop_count(row.path),
            row.path.composite_risk,
            row.queue_rank,
            row.severity_rank,
            int(row.has_credential),
            row.source_type,
            row.source_vendor,
            row.target_vendor,
            json.dumps(payload, sort_keys=True, separators=(",", ":")),
            now,
            int(row.is_kev),
            row.fix_first_rank,
            row.presentation_index,
            int(row.target_crown_jewel),
            row.remediation_binding,
        )


def path_from_json(raw: Any) -> AttackPath:
    data = raw if isinstance(raw, Mapping) else json.loads(raw)
    return AttackPath.from_dict(dict(data))


@dataclass(frozen=True, slots=True)
class StoredPathSet:
    """Ranked stored paths for one snapshot (``paths`` keeps derivation order)."""

    scan_id: str
    created_at: str
    paths: list[AttackPath]


@dataclass(frozen=True, slots=True)
class StoredQueuePage:
    """One attack-path queue page read in stored queue order."""

    scan_id: str
    created_at: str
    paths: list[AttackPath]
    total: int
    snapshot_total: int


def queue_filter_sql(
    *, placeholder: str, min_severity: str | None, has_credential: bool | None, source_type: str | None
) -> tuple[str, list[Any]]:
    """SQL predicate over the stored queue facets, mirroring ``path_matches_filters``."""
    clauses: list[str] = []
    params: list[Any] = []
    if min_severity:
        clauses.append(f"severity_rank >= {placeholder}")
        params.append(severity_rank(min_severity))
    if has_credential is not None:
        clauses.append(f"has_credential = {placeholder}")
        params.append(int(has_credential))
    if source_type:
        clauses.append(f"source_type = {placeholder}")
        params.append(source_type)
    return "".join(f" AND {clause}" for clause in clauses), params


def _derive_on_read(graph: UnifiedGraph) -> list[AttackPath]:
    return _derived_attack_paths(graph)


def resolve_snapshot_attack_paths(graph: UnifiedGraph, graph_store: Any) -> list[AttackPath]:
    """The snapshot's ranked path set: stored rows when current, else derived now.

    Stored rows are only equivalent to a derivation over the *whole* snapshot,
    so a budget-truncated load or a store without the index derives instead.
    """
    reader = getattr(graph_store, "snapshot_attack_paths", None)
    if reader is not None and stored_paths_current(graph.analysis_status) and not graph.completeness.truncated:
        stored = reader(tenant_id=graph.tenant_id, scan_id=graph.scan_id)
        if stored is not None:
            return list(stored.paths)
    return _derive_on_read(graph)


__all__ = [
    "MAX_RISK_KEY",
    "stored_path_summary",
    "DERIVATION_VERSION",
    "PATHS_ANALYSIS_KEY",
    "SNAPSHOT_PATH_COLUMNS",
    "SnapshotPath",
    "StoredPathSet",
    "StoredQueuePage",
    "queue_filter_sql",
    "materialize_snapshot_paths",
    "occurrence_path_keys",
    "path_from_json",
    "path_identity",
    "paths_analysis_status",
    "prepare_snapshot_paths",
    "resolve_snapshot_attack_paths",
    "snapshot_path_rows",
    "stored_paths_current",
]
