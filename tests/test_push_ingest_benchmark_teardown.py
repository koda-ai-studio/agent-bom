"""The push-ingest benchmark finishes the work a commit starts before deleting its database.

A pushed job reads ``stored`` before its worker records the posture trend and
schedules warm-ups. The nightly benchmark used to delete its temporary control
plane at that point, so the still-running worker failed with ``no such table``
and the directory cleanup raced its writes. Post-commit work is slowed here so
the race is deterministic.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_WRAPPER = """
import runpy, sys, time
sys.path.insert(0, {src!r})
sys.path.insert(0, {root!r})
from agent_bom.api import push_ingest_worker

original = push_ingest_worker._record_push_trend

def slow_post_commit(*args, **kwargs):
    time.sleep(2.0)
    original(*args, **kwargs)
    print("post-commit work finished", file=sys.stderr, flush=True)

push_ingest_worker._record_push_trend = slow_post_commit
sys.argv = [{script!r}, "--agents", "5", "--readers", "2", "--health-p99-ms", "100000"]
runpy.run_path({script!r}, run_name="__main__")
"""


def _run_benchmark(tmp_path, isolation: str) -> subprocess.CompletedProcess[str]:
    script = str(ROOT / "scripts" / "run_push_ingest_benchmark.py")
    wrapper = _WRAPPER.format(src=str(ROOT / "src"), root=str(ROOT), script=script)
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGENT_BOM_DB")}
    env.update({"TMPDIR": str(tmp_path), "PYTHONPATH": str(ROOT / "src"), "AGENT_BOM_PUSH_INGEST_ISOLATION": isolation})
    return subprocess.run([sys.executable, "-c", wrapper], capture_output=True, text=True, timeout=300, env=env, check=False)


def _assert_clean(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0, result.stderr[-4000:]
    for failure in ("Traceback", "Directory not empty", "Unhandled API scan worker failure", "no such table", "unable to open database"):
        assert failure not in result.stderr, result.stderr[-4000:]
    measurement = json.loads(result.stdout.strip().splitlines()[-1])
    assert measurement["ingest_status"] == "stored" and measurement["jobs_stored"] == 1


def test_benchmark_drains_a_live_child_ingest_before_cleanup(tmp_path):
    # Child-process ingest runs the post-commit work in the child, where the slowed hook above does not apply; the
    # benchmark must still wait for that child before deleting its database.
    _assert_clean(_run_benchmark(tmp_path, "process"))


def test_benchmark_drains_a_live_post_commit_worker_before_cleanup(tmp_path):
    # In-process ingest, where the slowed post-commit hook makes the cleanup race deterministic.
    result = _run_benchmark(tmp_path, "thread")
    assert result.returncode == 0, result.stderr[-4000:]
    assert "post-commit work finished" in result.stderr
    for failure in ("Traceback", "Directory not empty", "Unhandled API scan worker failure", "no such table", "unable to open database"):
        assert failure not in result.stderr, result.stderr[-4000:]
    measurement = json.loads(result.stdout.strip().splitlines()[-1])
    assert measurement["ingest_status"] == "stored" and measurement["jobs_stored"] == 1
    assert not list(tmp_path.glob("push-bench-*"))


def test_drain_reports_nothing_busy_when_no_work_was_started():
    sys.path.insert(0, str(ROOT))
    from scripts.run_push_ingest_benchmark import drain_background_work

    assert drain_background_work(timeout=5.0) == []


def _simulate_push(monkeypatch, *, retry_job="one", health_status=200, retry_status=201, ingest="queued", missing=False):
    import asyncio
    from types import SimpleNamespace

    import httpx

    from agent_bom.api import stores
    from scripts import run_push_ingest_benchmark as bench

    clock = SimpleNamespace(now=0.0)
    calls = []

    def handle(request):
        if request.method == "POST":
            calls.append(request.url.path)
            if len(calls) == 1:
                clock.now = 0.05
                return httpx.Response(202, json={"job_id": "one", "status_url": "/status", "ingest": ingest})
            clock.now = 2.0
            return httpx.Response(retry_status, json={"job_id": retry_job, "status": "stored"})
        if request.url.path == "/status":
            if missing or (ingest == "committing" and len(calls) == 1):
                return httpx.Response(404)
            clock.now += 0.1
            return httpx.Response(200, json={"job_id": "one", "status": "stored"})
        return httpx.Response(health_status)

    monkeypatch.setattr(bench, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(bench, "_body", lambda *args: b"{}")
    monkeypatch.setattr(httpx, "ASGITransport", lambda **kwargs: httpx.MockTransport(handle))
    monkeypatch.setattr(stores, "_get_store", lambda: SimpleNamespace(list_all=lambda **kwargs: ["one"]))
    result = asyncio.run(bench.run(1, 1, "async", 1))
    assert calls == ["/v1/results/push"] * 2
    return result


def test_ingest_latency_excludes_the_retry_delay(monkeypatch):
    result = _simulate_push(monkeypatch)
    assert result["time_to_response_seconds"] == 0.05
    assert result["time_to_committed_seconds"] == 0.15


def test_retry_can_win_the_reservation_before_the_initial_post(monkeypatch):
    # The first POST sees the retry's reserved ID before it has admitted a job.
    result = _simulate_push(monkeypatch, ingest="committing")
    assert result["ingest_status"] == "stored"
    assert result["time_to_committed_seconds"] >= 2.0


def test_missing_job_after_admission_still_fails(monkeypatch):
    import httpx
    import pytest

    for ingest in ("queued", "committing"):
        with pytest.raises(httpx.HTTPStatusError) as failure:
            _simulate_push(monkeypatch, ingest=ingest, missing=True)
        assert failure.value.response.status_code == 404


def test_failed_reader_is_not_a_fast_probe(monkeypatch):
    import httpx
    import pytest

    with pytest.raises(httpx.HTTPStatusError):
        _simulate_push(monkeypatch, health_status=503)


def test_rejected_or_unrelated_retry_fails_the_benchmark(monkeypatch):
    import pytest

    for job, status in (("two", 201), ("one", 503)):
        with pytest.raises(RuntimeError, match="retry"):
            _simulate_push(monkeypatch, retry_job=job, retry_status=status)


def test_reader_quantiles_never_extrapolate_beyond_observations():
    import pytest

    from scripts.run_push_ingest_benchmark import _quantile

    assert _quantile([0.01, 0.2], 99) == 0.2
    assert _quantile([0.12], 50) == 0.12
    with pytest.raises(ValueError, match="samples"):
        _quantile([], 99)


def test_first_probe_and_worst_case_are_retained_separately(monkeypatch):
    result = _simulate_push(monkeypatch)
    assert result["health_samples"] > 0
    assert result["health_max_ms"] >= result["health_first_ms"] >= 0
    assert result["health_max_ms"] >= result["health_p99_ms"]


def test_benchmark_reports_a_live_findings_worker_before_cleanup(monkeypatch):
    import threading

    from agent_bom.api import findings_first_page_prewarm, pipeline
    from scripts.run_push_ingest_benchmark import drain_background_work

    release = threading.Event()
    worker = threading.Thread(target=release.wait, args=(10,))
    monkeypatch.setattr(pipeline, "shutdown_scan_executor", lambda **kwargs: None)
    monkeypatch.setattr(findings_first_page_prewarm, "_WORKER", worker)
    worker.start()
    try:
        assert "findings first-page warm-up" in drain_background_work(timeout=0.05)
    finally:
        release.set()
        worker.join(5)
    assert drain_background_work(timeout=5) == []
