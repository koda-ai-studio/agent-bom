"""Recorded directions and their traversal mirrors must keep distinct receipts."""

from agent_bom.graph.container import UnifiedGraph, apply_node_budget
from agent_bom.graph.edge import UnifiedEdge
from agent_bom.graph.node import UnifiedNode
from agent_bom.graph.types import EntityType, RelationshipType


def _shared(source: str, target: str, receipt: str, confidence: float) -> UnifiedEdge:
    return UnifiedEdge(
        source,
        target,
        RelationshipType.SHARES_SERVER,
        direction="bidirectional",
        traversable=False,
        confidence=confidence,
        provenance={"source": receipt},
        evidence={"tier": "derived", "source": "blast-radius", "derived_via": "shared_server", receipt: True},
    )


def _agents() -> UnifiedGraph:
    graph = UnifiedGraph()
    for name in ("a", "b", "c"):
        graph.add_node(UnifiedNode(name, EntityType.AGENT, name))
    return graph


def test_opposite_observations_never_merge_into_a_traversal_mirror() -> None:
    graph = _agents()
    graph.add_edge(_shared("a", "b", "first", 0.3))
    graph.add_edge(_shared("b", "a", "second", 0.4))
    graph.add_edge(_shared("b", "a", "confirmed", 0.9))

    forward, backward = graph.edges
    assert "confirmed" not in forward.evidence
    assert forward.provenance == {"source": "first"}
    assert backward.evidence["confirmed"] is True
    assert backward.provenance["sources"] == ["second", "confirmed"]
    assert backward.confidence == 0.9
    for endpoint in ("a", "b"):
        assert sorted(edge.confidence for edge in graph.edges_from(endpoint)) == [0.3, 0.9]
        assert sorted(edge.confidence for edge in graph.edges_to(endpoint)) == [0.3, 0.9]


def test_reverse_confidence_survives_rekey_and_budget_rebuild() -> None:
    graph = _agents()
    graph.add_edge(_shared("a", "b", "first", 0.3))
    graph.add_edge(_shared("a", "c", "discarded", 0.2))
    apply_node_budget(graph, 2)
    graph.rekey_nodes({"b": "d"})
    graph.add_stored_edge(_shared("a", "d", "confirmed", 0.9))
    assert len(graph.edges) == 1
    assert graph.edges_from("d")[0].confidence == 0.9
    assert graph.edges_to("a")[0].evidence["confirmed"] is True
    graph.add_node(UnifiedNode("c", EntityType.AGENT, "c"))
    graph.add_edge(_shared("a", "c", "fresh", 0.7))
    assert len(graph.edges) == 2
    assert "discarded" not in graph.edges[-1].evidence


def test_duplicate_lookup_does_not_walk_a_hubs_neighbors() -> None:
    class CountReads(list):
        reads = 0

        def __iter__(self):
            for item in super().__iter__():
                self.reads += 1
                yield item

    graph = UnifiedGraph()
    for i in range(128):
        graph.add_stored_edge(UnifiedEdge("hub", str(i), RelationshipType.DEPENDS_ON))
    neighbors = CountReads(graph.adjacency["hub"])
    graph.adjacency["hub"] = neighbors
    graph.add_stored_edge(UnifiedEdge("hub", "127", RelationshipType.DEPENDS_ON, evidence={"checked": True}))
    assert len(graph.edges) == 128
    assert graph.edges[-1].evidence["checked"] is True
    assert neighbors.reads == 0
