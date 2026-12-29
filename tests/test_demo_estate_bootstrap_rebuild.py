"""The maintenance tick must not rebuild the enterprise estate once it is seeded.

``_cleanup_tick`` calls ``maybe_bootstrap_demo_estate`` every minute. Building
and validating the composed enterprise estate is the expensive part, so a seed
that is complete for the current estate version returns before it; a version
change, a lost scan job or a stale graph still reseed.
"""

from __future__ import annotations

import asyncio

import pytest
from starlette.testclient import TestClient

from agent_bom.demo_estate import enterprise_composition
from agent_bom.demo_estate.bootstrap import maybe_bootstrap_demo_estate


@pytest.fixture
def build_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    real = enterprise_composition.build_demo_estate

    def spy(*args, **kwargs):
        calls.append(kwargs.get("tenant_id", ""))
        return real(*args, **kwargs)

    monkeypatch.setattr(enterprise_composition, "build_demo_estate", spy)
    return calls


def test_cleanup_and_recovery_of_a_seeded_estate(
    demo_estate_client: TestClient,
    build_calls: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Follow one private seed through normal maintenance, upgrade and job loss."""
    from agent_bom.api import stores as api_stores
    from agent_bom.api.server import _cleanup_tick
    from agent_bom.demo_estate import bootstrap
    from agent_bom.demo_estate.showcase_graph import SHOWCASE_TENANT

    asyncio.run(_cleanup_tick())
    asyncio.run(_cleanup_tick())

    assert build_calls == []
    summary = maybe_bootstrap_demo_estate()
    assert build_calls == []
    assert summary["reason"] == "demo_jobs_present" and summary["rebuild_skipped"] is True
    assert summary["enterprise_contract"]["content_hash"]

    monkeypatch.setattr(bootstrap, "DEMO_ESTATE_SEED_MARKER", ("changed",))
    upgraded = maybe_bootstrap_demo_estate()
    assert len(build_calls) == 1
    assert "rebuild_skipped" not in upgraded
    assert upgraded["estate_seed_marker"] == ["changed"]
    assert maybe_bootstrap_demo_estate()["rebuild_skipped"] is True
    assert len(build_calls) == 1

    # Keep the upgraded marker current. Only losing jobs should trigger this rebuild.
    store = api_stores._get_store()
    jobs = list(store.list_all(tenant_id=SHOWCASE_TENANT))
    assert jobs
    for job in jobs:
        store.delete(job.job_id, tenant_id=SHOWCASE_TENANT)
    assert not list(store.list_all(tenant_id=SHOWCASE_TENANT))

    # Recovery reads the memoized composition for the contract and the scan.
    build_calls.clear()
    recovered = maybe_bootstrap_demo_estate()
    assert build_calls and recovered["seeded"] is True
    assert recovered["estate_seed_marker"] == ["changed"]
    assert list(store.list_all(tenant_id=SHOWCASE_TENANT))
    build_calls.clear()
    assert maybe_bootstrap_demo_estate()["rebuild_skipped"] is True
    assert build_calls == []
