"""Containment must claim the exact reviewed microsecond after a store round trip."""

import pytest

from agent_bom.api.fleet_store import FleetAgent, FleetLifecycleState, SQLiteFleetStore


@pytest.mark.parametrize("suffix", ["Z", "+00:00"])
def test_quarantine_matches_reviewed_utc_revision_once(tmp_path, suffix):
    store = SQLiteFleetStore(str(tmp_path / "fleet.db"))
    for tenant in ("alpha", "beta"):
        agent = FleetAgent(agent_id="same", name="tool", agent_type="custom", tenant_id=tenant)
        # Existing writers assign datetime.isoformat() after model validation.
        agent.updated_at = "2026-01-01T00:00:00.123456" + suffix
        store.put(agent)
        # Simulate rows written before SQLite normalized every upsert.
        store._conn.execute(
            "UPDATE fleet_agents SET updated_at = ?, data = ? WHERE tenant_id = ?", (agent.updated_at, agent.model_dump_json(), tenant)
        )
    reviewed = store.get("same", tenant_id="alpha").updated_at
    assert reviewed == "2026-01-01T00:00:00.123456Z"
    assert not store.quarantine_if_current("same", tenant_id="alpha", updated_at="2026-01-01T00:00:00.123455Z")
    assert store.quarantine_if_current("same", tenant_id="alpha", updated_at=reviewed)
    assert not store.quarantine_if_current("same", tenant_id="alpha", updated_at=reviewed)
    assert store.get("same", tenant_id="alpha").lifecycle_state == FleetLifecycleState.QUARANTINED
    assert store.get("same", tenant_id="beta").lifecycle_state == FleetLifecycleState.DISCOVERED
