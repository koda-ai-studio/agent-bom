"""The write-time drill index costs a bounded fraction of the graph it indexes, and nothing for a flat estate.

``materialize_drill_scopes`` runs inside snapshot persistence. Computing the
stored roll-ups needs per-node facts, node positions and the containment map
for the whole graph; measured with tracemalloc against one full copy of a
connected estate (scripts/connected_scale_estate.py):

    nodes    stored scopes   peak / full copy   retained / full copy
    3,000          1               0.40                0.15
    12,000         5               0.41                0.10
    48,000        25               0.51                0.18

That per-node state is inherent to the roll-ups; it is released before the
snapshot is written. A graph with no scope above the drill budget stores no
drill index at all and pays only the relationship breakdown, which keeps the
persist leg of a flat snapshot (test_graph_persist_pipeline_scale_bound) a
small fraction of a copy.
"""

from __future__ import annotations

import tracemalloc

import pytest

from agent_bom.graph.drill_materialize import materialize_drill_scopes
from scripts.connected_scale_estate import build_connected_estate
from tests.test_graph_persist_pipeline_scale_bound import _synthetic_graph

pytestmark = pytest.mark.graph_contract("warn")


def _full_copy_and_materializer_peak(build) -> tuple[int, int, int]:
    tracemalloc.start()
    graph = build()
    _, full = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    tracemalloc.start()
    index = materialize_drill_scopes(graph)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return full, peak, len(index)


def test_a_containment_estate_index_stays_a_bounded_fraction_of_the_graph():
    full_small, peak_small, scopes_small = _full_copy_and_materializer_peak(lambda: build_connected_estate(3000)[0])
    full_large, peak_large, scopes_large = _full_copy_and_materializer_peak(lambda: build_connected_estate(12000)[0])
    assert scopes_small and scopes_large, "the estates must have scopes above the drill budget"
    ratio_small, ratio_large = peak_small / full_small, peak_large / full_large
    # Measured 0.40 / 0.41 (see the module docstring); a second graph copy would push this past 1.0.
    assert ratio_small < 0.5, ratio_small
    assert ratio_large < 0.5, ratio_large
    assert ratio_large <= ratio_small * 1.25, (ratio_small, ratio_large)


def test_a_flat_estate_stores_no_drill_index_and_allocates_almost_nothing():
    full, peak, scopes = _full_copy_and_materializer_peak(lambda: _synthetic_graph("flat", 12000))
    assert scopes == 0
    # Only the containment check and the relationship breakdown: measured 0.004 of a copy.
    assert peak / full < 0.1, peak / full
