"""One served attack path per hop chain."""

from __future__ import annotations

from agent_bom.graph.container import AttackPath
from agent_bom.graph.path_evidence import ALTERNATE_RELATIONSHIPS, rank_attack_path


def rank_unique_paths(paths: list[AttackPath]) -> list[AttackPath]:
    """One served path per hop chain (highest-ranked wins); never empty or a loop.

    Parallel edges between the same hops (a resource that both ``exposed_to``
    and ``stores`` one data store) are one path: the winner keeps the
    relationship chains it displaced under ``analysis`` so each hop receipt can
    still name every relationship recorded for it.

    A single-hop entry is a standing principal finding (admin-equivalent role,
    toxic combination) that must still reach the queue, so it is kept.
    """
    unique: list[AttackPath] = []
    served: dict[tuple[str, str, tuple[str, ...]], AttackPath] = {}
    alternates: dict[int, list[list[str]]] = {}
    for path in sorted(paths, key=rank_attack_path):
        if not path.hops or (len(path.hops) > 1 and path.source == path.target):
            continue
        identity = (path.source, path.target, tuple(path.hops))
        winner = served.get(identity)
        if winner is not None:
            chains = alternates.setdefault(id(winner), [])
            if path.edges != winner.edges and path.edges not in chains:
                chains.append(list(path.edges))
            continue
        served[identity] = path
        unique.append(path)
    for path in unique:
        displaced = alternates.get(id(path))
        if displaced:
            path.analysis = {**(path.analysis or {}), ALTERNATE_RELATIONSHIPS: sorted(displaced)}
        elif path.analysis and ALTERNATE_RELATIONSHIPS in path.analysis:
            path.analysis = {k: v for k, v in path.analysis.items() if k != ALTERNATE_RELATIONSHIPS}
    return unique


__all__ = ["rank_unique_paths"]
