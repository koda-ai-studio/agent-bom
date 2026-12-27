"""A second durable store can write without warming the module singleton."""

from agent_bom.mcp_tools.result_store import DurableScanResultStore
from tests.conftest import _reset_runtime_state


def test_runtime_reset_clears_worker_results_across_store_instances():
    writer = DurableScanResultStore(max_entries=2, ttl_seconds=60)
    writer.put("local", {"report": {"scan_id": "previous-test"}})
    assert writer.latest("local") is not None

    _reset_runtime_state()

    assert writer.latest("local") is None
    writer.put("local", {"report": {"scan_id": "next-test"}})
    assert writer.latest("local")[1]["report"]["scan_id"] == "next-test"
