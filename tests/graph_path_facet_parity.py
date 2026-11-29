"""Shared parity check: stored queue facets answer exactly what today's read-time ranking answers."""

from __future__ import annotations

import itertools
from typing import Any

from agent_bom.graph.attack_path_queue_rank import path_is_kev, rank_attack_paths
from agent_bom.graph.path_derivation import _derived_attack_paths


def mark_kev(graph: Any, every: int = 3) -> int:
    """Flag every *every*-th vulnerability known-exploited (the KEV verdict reads ``attributes.is_kev is True``)."""
    flagged = 0
    vulns = sorted(
        node_id for node_id, node in graph.nodes.items() if str(getattr(node.entity_type, "value", node.entity_type)) == "vulnerability"
    )
    for index, node_id in enumerate(vulns):
        if index % every == 0:
            graph.nodes[node_id].attributes = {**(graph.nodes[node_id].attributes or {}), "is_kev": True}
            flagged += 1
    return flagged


def filter_combinations(loaded: Any) -> list[dict[str, Any]]:
    sources = sorted(
        {
            str(getattr(loaded.nodes[p.hops[0]].entity_type, "value", ""))
            for p in _derived_attack_paths(loaded)
            if p.hops and p.hops[0] in loaded.nodes
        }
    )
    severities = [None, "critical", "high", "medium", "low"]
    combos = []
    for severity, credential, source in itertools.product(severities, (None, True, False), [None, *sources[:2], "no-such-type"]):
        combos.append(
            {
                key: value
                for key, value in (("min_severity", severity), ("has_credential", credential), ("source_type", source))
                if value is not None
            }
        )
    return combos


def assert_queue_parity(store: Any, *, tenant: str, scan: str, cap: int) -> int:
    """Every filter combination, page and KEV slice equals the reference; returns how many KEV paths were exercised."""
    loaded = store.load_graph(tenant_id=tenant, scan_id=scan)
    derived = _derived_attack_paths(loaded)
    kev_seen = 0
    for filters in filter_combinations(loaded):
        expected = rank_attack_paths(derived, loaded.nodes, **filters)
        for offset, limit in ((0, 5), (3, 4), (len(expected) + 2, 5)):
            page = store.snapshot_queue_page(tenant_id=tenant, scan_id=scan, offset=offset, limit=limit, **filters)
            assert page is not None, filters
            assert page.total == len(expected), filters
            assert [p.to_dict() for p in page.paths] == [p.to_dict() for p in expected[offset : offset + limit]], (filters, offset)
            for kev in (True, False):
                window = expected[:cap]
                matched = [p for p in window if path_is_kev(p, loaded.nodes) == kev]
                kev_seen += len(matched) if kev and offset == 0 else 0
                found = store.snapshot_kev_page(tenant_id=tenant, scan_id=scan, kev=kev, cap=cap, offset=offset, limit=limit, **filters)
                assert found is not None, filters
                assert (found.total, found.filtered_total) == (len(matched), len(expected)), (filters, kev)
                assert [p.to_dict() for p in found.paths] == [p.to_dict() for p in matched[offset : offset + limit]], (filters, kev, offset)
    return kev_seen
