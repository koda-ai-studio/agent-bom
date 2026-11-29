"""Fix-first order of a snapshot's stored paths, fixed once when the snapshot is written.

The fix-first view ranks every stored path by :func:`path_rank_tuple`, groups
the ranked paths by presentation key, and clusters crown-jewel campaigns from
the paths that end at a crown jewel. All three need every path's hop nodes,
which a read could only get by loading the whole snapshot. Persistence has the
whole graph in memory anyway, so it records per path:

* ``fix_first_rank``: position in that ranking (stable over stored order);
* ``presentation_index``: position of the path's presentation group, groups
  ordered by their best-ranked member;
* ``target_crown_jewel``: whether the path ends at a crown jewel;
* ``remediation_binding``: for the ``MAX_PATHS`` best-ranked paths, what the
  path contributes to remediation priorities (:class:`PathBinding`).

The snapshot's paths status records the totals the view reports over all
paths (presentation groups, distinct exposure ids) and how many crown-jewel
nodes the snapshot holds: when there are some but no path ends at one, the view
runs the whole-graph campaign engine, which an indexed read cannot reproduce.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from agent_bom.graph.attack_path_fusion import _is_crown_jewel
from agent_bom.graph.container import AttackPath, UnifiedGraph
from agent_bom.graph.exposure import exposure_path_id
from agent_bom.graph.path_presentation import _path_semantic_key
from agent_bom.graph.path_ranking import path_rank_tuple
from agent_bom.graph.remediation_priorities import MAX_PATHS, bound_finding_pairs, path_binding

# Bump when rank, grouping or the crown-jewel facts can change for the same snapshot.
FIX_FIRST_INDEX_VERSION = 3
FIX_FIRST_OBSERVED_KEY = "fix_first_index"
CROWN_JEWEL_NODES_KEY = "crown_jewel_nodes"
CROWN_JEWEL_PATHS_KEY = "crown_jewel_paths"
PRESENTATION_GROUPS_KEY = "presentation_groups"
EXPOSURE_PATHS_KEY = "exposure_paths"


@dataclass(frozen=True, slots=True)
class FixFirstOrder:
    rank: list[int]
    presentation_index: list[int]
    target_crown_jewel: list[bool]
    remediation_binding: list[str]
    crown_jewel_nodes: int
    presentation_groups: int
    exposure_paths: int

    def observed(self) -> dict[str, Any]:
        """The snapshot-level facts recorded in the paths analysis status."""
        return {
            FIX_FIRST_OBSERVED_KEY: FIX_FIRST_INDEX_VERSION,
            CROWN_JEWEL_NODES_KEY: self.crown_jewel_nodes,
            CROWN_JEWEL_PATHS_KEY: sum(self.target_crown_jewel),
            PRESENTATION_GROUPS_KEY: self.presentation_groups,
            EXPOSURE_PATHS_KEY: self.exposure_paths,
        }


def _digest(key: str) -> bytes:
    return hashlib.blake2b(key.encode("utf-8"), digest_size=16).digest()


def fix_first_order(graph: UnifiedGraph, paths: Sequence[AttackPath]) -> FixFirstOrder:
    """The view's ranking and grouping over ``paths`` (in stored order), with crown-jewel facts."""
    ranked = sorted(range(len(paths)), key=lambda index: path_rank_tuple(graph, paths[index]), reverse=True)
    rank = [0] * len(paths)
    presentation_index = [0] * len(paths)
    # Groups and exposure ids are counted by 16-byte digests: holding every key string of a 10^6-node
    # estate's paths at once cost several hundred MiB during the save.
    groups: dict[bytes, int] = {}
    for position, index in enumerate(ranked):
        rank[index] = position
        presentation_index[index] = groups.setdefault(_digest(_path_semantic_key(graph, paths[index])), len(groups))
    jewel_ids = {node_id for node_id, node in graph.nodes.items() if _is_crown_jewel(node)}
    bound = bound_finding_pairs(graph)
    bindings = [""] * len(paths)
    for index in ranked[:MAX_PATHS]:
        bindings[index] = path_binding(graph, paths[index], bound).to_json()
    return FixFirstOrder(
        rank,
        presentation_index,
        [path.target in jewel_ids for path in paths],
        bindings,
        crown_jewel_nodes=len(jewel_ids),
        presentation_groups=len(groups),
        exposure_paths=len({_digest(exposure_path_id(path)) for path in paths}),
    )


@dataclass(frozen=True, slots=True)
class StoredFixFirstIndex:
    """What an unfocused fix-first read needs from one snapshot, read through its indexes.

    ``group_paths`` holds every path of the first presentation groups as
    ``(presentation_index, path)`` in rank order; ``remediation_bindings``
    the recorded bindings of the best-ranked paths, in rank order;
    ``jewel_paths`` the first paths ending at a crown jewel, in stored order,
    out of ``crown_jewel_paths``.
    """

    scan_id: str
    created_at: str
    analysis_status: dict[str, Any]
    node_count: int
    edge_count: int
    total_paths: int
    presentation_groups: int
    exposure_paths: int
    crown_jewel_paths: int
    group_paths: list[tuple[int, AttackPath]]
    remediation_bindings: list[str]
    jewel_paths: list[AttackPath]


def fix_first_index_facts(observed: Any) -> dict[str, int] | None:
    """The recorded fix-first facts of a paths status ``observed`` mapping; ``None`` when not current."""
    if not isinstance(observed, dict) or observed.get(FIX_FIRST_OBSERVED_KEY) != FIX_FIRST_INDEX_VERSION:
        return None
    keys = (CROWN_JEWEL_NODES_KEY, CROWN_JEWEL_PATHS_KEY, PRESENTATION_GROUPS_KEY, EXPOSURE_PATHS_KEY)
    if not all(isinstance(observed.get(key), int) for key in keys):
        return None
    return {key: int(observed[key]) for key in keys}


__all__ = [
    "CROWN_JEWEL_NODES_KEY",
    "CROWN_JEWEL_PATHS_KEY",
    "EXPOSURE_PATHS_KEY",
    "FIX_FIRST_INDEX_VERSION",
    "FIX_FIRST_OBSERVED_KEY",
    "PRESENTATION_GROUPS_KEY",
    "FixFirstOrder",
    "StoredFixFirstIndex",
    "fix_first_index_facts",
    "fix_first_order",
]
