from agent_bom.output import report_diff


def test_named_relationships_keep_unmapped_endpoints_and_machine_ids():
    row = {"from": "opaque-1", "to": "opaque-2", "type": "runs"}
    current = {"inventory_snapshot": {"agents": [{"id": "opaque-1", "name": "editor"}], "servers": [{"id": "opaque-2", "name": "storage"}]}}
    labels = report_diff.relationship_labels(current)
    assert report_diff.relationship_line(row, labels) == "editor -[runs]-> storage"
    assert row["from"] == "opaque-1"
    assert report_diff.relationship_line({**row, "to": "missing"}, labels).endswith("missing")
