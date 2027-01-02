"""Post-commit warm-ups share one slot: each loads whole graphs, so running them at once multiplied peak memory."""

from __future__ import annotations

import threading
import time

from agent_bom.api import exec_read_prewarm, finding_reachability_prewarm, graph_rollup_prewarm


def test_rollup_reachability_and_exec_warm_ups_never_overlap(monkeypatch):
    lock = threading.Lock()
    running: list[str] = []
    overlaps: list[tuple[str, ...]] = []
    finished = threading.Event()
    done: list[str] = []

    def work(name):
        with lock:
            running.append(name)
            if len(running) > 1:
                overlaps.append(tuple(running))
        time.sleep(0.2)
        with lock:
            running.remove(name)
            done.append(name)
            if len(done) == 3:
                finished.set()

    monkeypatch.setattr(graph_rollup_prewarm, "prewarm_rollup", lambda store, *, tenant_id: work("rollup"))
    monkeypatch.setattr(finding_reachability_prewarm, "prewarm_reachability_index", lambda store, *, tenant_id: work("reachability"))

    async def exec_reads(tenant_id):
        work("exec")
        return {}

    monkeypatch.setattr(exec_read_prewarm, "warm_exec_reads", exec_reads)
    monkeypatch.setattr(exec_read_prewarm, "exec_prewarm_enabled", lambda: True)
    monkeypatch.setenv("AGENT_BOM_GRAPH_ROLLUP_PREWARM", "1")
    monkeypatch.setenv("AGENT_BOM_FINDING_REACHABILITY_PREWARM", "1")

    graph_rollup_prewarm.schedule_rollup_prewarm(object, tenant_id="slot-tenant")
    finding_reachability_prewarm.schedule_reachability_prewarm(object, tenant_id="slot-tenant")
    exec_read_prewarm.schedule_exec_prewarm("slot-tenant")

    assert finished.wait(10), done
    assert graph_rollup_prewarm.wait_idle(5) and finding_reachability_prewarm.wait_idle(5)
    assert sorted(done) == ["exec", "reachability", "rollup"]
    assert overlaps == []


def test_optional_reads_do_not_start_after_the_build_wait_expires(monkeypatch):
    from agent_bom.api import findings_first_page_prewarm, graph_warmup_slot

    reads = []
    idle = False
    monkeypatch.setattr(graph_warmup_slot, "wait_for_current_builds", lambda timeout: idle)
    monkeypatch.setattr(graph_rollup_prewarm, "prewarm_rollup", lambda store, *, tenant_id: reads.append(("rollup", tenant_id)))
    monkeypatch.setattr(
        finding_reachability_prewarm, "prewarm_reachability_index", lambda store, *, tenant_id: reads.append(("reachability", tenant_id))
    )
    monkeypatch.setattr(findings_first_page_prewarm, "warm_first_page", lambda tenant: reads.append(("findings", tenant)))

    async def exec_reads(tenant_id):
        reads.append(("exec", tenant_id))

    monkeypatch.setattr(exec_read_prewarm, "warm_exec_reads", exec_reads)
    monkeypatch.setenv("AGENT_BOM_EXEC_PREWARM", "1")
    monkeypatch.setenv("AGENT_BOM_GRAPH_ROLLUP_PREWARM", "1")
    monkeypatch.setenv("AGENT_BOM_FINDING_REACHABILITY_PREWARM", "1")
    monkeypatch.setenv("AGENT_BOM_FINDING_WALK_CACHE", "1")

    def schedule(tenant):
        graph_rollup_prewarm.schedule_rollup_prewarm(object, tenant_id=tenant)
        finding_reachability_prewarm.schedule_reachability_prewarm(object, tenant_id=tenant)
        exec_read_prewarm.schedule_exec_prewarm(tenant)
        findings_first_page_prewarm.schedule(tenant)
        for module in (graph_rollup_prewarm, finding_reachability_prewarm, exec_read_prewarm, findings_first_page_prewarm):
            assert module.wait_idle(5)

    schedule("busy")
    assert reads == []
    idle = True
    schedule("ready")
    assert sorted(reads) == [(name, "ready") for name in ("exec", "findings", "reachability", "rollup")]
