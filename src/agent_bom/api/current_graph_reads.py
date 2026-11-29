"""Graph store reads the current-estate wrapper answers from its projection; every other method passes through."""

GRAPH_READS = frozenset(
    {
        "load_graph",
        "load_rollup_graph",
        "stored_drill_down",
        "stored_node_aggregates",
        "stored_scope_findings",
        "stored_top_level",
        "load_cluster_rows",
        "iter_nodes",
        "iter_edges",
        "snapshot_identity",
        "snapshot_stats",
        "page_nodes",
        "edges_for_node_ids",
        "first_incident_edges",
        "search_nodes",
        "query_inventory",
        "stored_inventory_summary",
        "nodes_by_ids",
        "existing_node_ids",
        "node_rank_fields",
        "bfs_paths",
        "impact_of",
        "traverse_subgraph",
        "attack_paths_for_sources",
        "longest_path_to",
        "attack_paths",
        "snapshot_attack_paths",
        "snapshot_queue_page",
        "snapshot_kev_page",
        "snapshot_path_summary",
        "snapshot_cross_vendor_page",
        "snapshot_fix_first_index",
        "incident_edges_page",
        "node_context",
        "resolve_node_aliases",
        "compliance_summary",
        "evidence_manifest",
    }
)

#: Stored roll-up payloads: the route labels them like any roll-up, so the wrapper adds no snapshot-stats fields.
STORED_PAYLOADS = frozenset({"stored_drill_down", "stored_top_level"})
