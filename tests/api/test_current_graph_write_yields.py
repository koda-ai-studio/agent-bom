"""The current-estate rebuild steps aside for requests while it writes the projection, not only while it loads."""

from __future__ import annotations

from agent_bom.api.current_graph import current_graph_store
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.models import JobStatus, ScanJob, ScanRequest
from agent_bom.api.store import SQLiteJobStore
from agent_bom.core import background_yield
from agent_bom.graph.builder import build_unified_graph_from_report
from scripts.generate_graph_benchmark_estate import generate_estate


def test_projection_write_pauses_for_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path / "state"))
    jobs = SQLiteJobStore(str(tmp_path / "jobs.db"))
    graphs = SQLiteGraphStore(tmp_path / "graphs.db")
    # Two sources: a single one is copied in SQL, without a Python write.
    for seed in (7, 8):
        report, _summary = generate_estate(agents=15, seed=seed, vulnerable_package_rate=0.08)
        report["scan_id"] = f"yield-scan-{seed}"
        report["scan_run"] = {"outcome": "complete"}
        graph = build_unified_graph_from_report(report, tenant_id="yield", scan_id=report["scan_id"])
        graphs.save_graph(graph)
        jobs.put(
            ScanJob(
                job_id=report["scan_id"],
                tenant_id="yield",
                status=JobStatus.DONE,
                created_at=report["generated_at"],
                completed_at=report["generated_at"],
                request=ScanRequest(),
                target={"path": f"yield-repository-{seed}"},
                result=report,
            )
        )
    store = current_graph_store(graphs, jobs)
    writing = False
    pauses_while_writing = 0
    original_save = store._projection_store.save_graph_streaming

    def save(**kwargs):
        nonlocal writing
        writing = True
        try:
            return original_save(**kwargs)
        finally:
            writing = False

    def pause() -> None:
        nonlocal pauses_while_writing
        pauses_while_writing += writing

    monkeypatch.setattr(store._projection_store, "save_graph_streaming", save)
    monkeypatch.setattr(background_yield, "pause_for_requests", pause)
    with background_yield.background_work():
        assert store._current_id("yield")
    assert pauses_while_writing >= 2
