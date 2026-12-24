#!/usr/bin/env python3
"""Measure report-push ingest with concurrent readers against a fresh SQLite control plane.

Pushes a deterministic synthetic estate (``generate_graph_benchmark_estate``)
through ``POST /v1/results/push`` in-process, retries the identical report once
(a client that timed out), and probes ``/health`` and ``/v1/jobs`` throughout.
Prints one JSON line and exits non-zero when a liveness or dedupe budget fails.

    python scripts/run_push_ingest_benchmark.py --agents 500 --mode async
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))


def _configure_environment(workdir: str) -> None:
    os.environ.setdefault("AGENT_BOM_DB", os.path.join(workdir, "control-plane.db"))
    os.environ.setdefault("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", "1")
    os.environ.setdefault("AGENT_BOM_NO_AUTH_ROLE", "admin")


def _body(agents: int, seed: int) -> bytes:
    from scripts.generate_graph_benchmark_estate import generate_estate

    report, _summary = generate_estate(agents=agents, seed=seed, vulnerable_package_rate=0.08)
    report = {key: value for key, value in report.items() if key in {"agents", "blast_radius", "summary", "scan_id"}}
    report.update({"source_id": "push-benchmark", "idempotency_key": f"bench-{agents}-{seed}"})
    return json.dumps(report).encode()


def _quantile(values: list[float], pct: int) -> float:
    """Nearest-rank latency, including the observed maximum for small p99 samples."""
    if not values:
        raise ValueError("no latency samples")
    return sorted(values)[(len(values) * pct - 1) // 100]


async def _probe(client, path: str, out: list[float], stop: asyncio.Event) -> None:  # noqa: ANN001
    while not stop.is_set():
        began = time.monotonic()
        response = await client.get(path)
        response.raise_for_status()
        out.append(time.monotonic() - began)
        await asyncio.sleep(0.05)


async def run(agents: int, seed: int, mode: str, readers: int, *, prepare_routes: bool = False) -> dict:
    import httpx

    from agent_bom.api.server import app

    # ASGITransport skips application startup. Keep the cold default and
    # optionally exercise the same bounded route preparation as the server.
    preparation = 0.0
    if prepare_routes:
        from agent_bom.api import route_warmup

        started = time.monotonic()
        await route_warmup.wait_for_route_warmup(route_warmup.start_route_warmup(app))
        preparation = time.monotonic() - started
    body = _body(agents, seed)
    headers = {"Content-Type": "application/json"}
    if mode == "async":
        headers["Prefer"] = "respond-async"
    health: list[float] = []
    jobs: list[float] = []
    stop = asyncio.Event()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://bench", timeout=3600) as client:
        probes = [asyncio.create_task(_probe(client, "/health", health, stop))]
        probes += [asyncio.create_task(_probe(client, "/v1/jobs", jobs, stop)) for _ in range(max(0, readers - 1))]

        async def delayed_retry():
            await asyncio.sleep(1.0)
            started = time.monotonic()
            retry = await client.post("/v1/results/push", content=body, headers=headers)
            return retry, time.monotonic() - started

        # The retry simulates a client timeout. It must not set a one-second
        # floor on either admission or the first observed commit.
        retry_task = asyncio.create_task(delayed_retry())
        try:
            began = time.monotonic()
            response = await client.post("/v1/results/push", content=body, headers=headers)
            response_seconds = time.monotonic() - began
            response.raise_for_status()
            receipt = response.json()
            job_id = receipt.get("job_id")
            if response.status_code == 202:
                status_url = receipt["status_url"]
                async with asyncio.timeout(600):
                    # Under load the delayed retry can reserve the key first. A
                    # "committing" replay names its future job before admission.
                    # Join that owner before polling, without ignoring any 404.
                    if receipt.get("ingest") == "committing":
                        await retry_task
                    while True:
                        status = await client.get(status_url)
                        status.raise_for_status()
                        receipt = status.json()
                        if receipt.get("status") in {"stored", "failed"}:
                            break
                        await asyncio.sleep(0.25)
            committed_seconds = time.monotonic() - began
            retry, retry_seconds = await retry_task
            if retry.status_code not in {201, 202} or not job_id or retry.json().get("job_id") != job_id:
                raise RuntimeError("push retry did not confirm the original job")
        finally:
            stop.set()
            if not retry_task.done():
                retry_task.cancel()
            await asyncio.gather(retry_task, return_exceptions=True)
            await asyncio.gather(*probes)
    if not health:
        raise ValueError("no health reader samples")
    if readers > 1 and not jobs:
        raise ValueError("no job reader samples")
    from agent_bom.api import stores

    return {
        "agents": agents,
        "mode": mode,
        "body_mb": round(len(body) / 1e6, 2),
        "first_status": response.status_code,
        "retry_status": retry.status_code,
        "retry_seconds": round(retry_seconds, 3),
        "time_to_response_seconds": round(response_seconds, 2),
        "time_to_committed_seconds": round(committed_seconds, 2),
        "ingest_status": receipt.get("status"),
        "jobs_stored": len(stores._get_store().list_all(all_tenants=True)),
        "route_preparation_requested": prepare_routes,
        "route_preparation_ms": round(preparation * 1000, 1),
        "health_samples": len(health),
        "health_first_ms": round(health[0] * 1000, 1),
        "health_max_ms": round(max(health) * 1000, 1),
        "jobs_read_samples": len(jobs),
        "health_p50_ms": round(_quantile(health, 50) * 1000, 1),
        "health_p99_ms": round(_quantile(health, 99) * 1000, 1),
        "jobs_read_p99_ms": round(_quantile(jobs, 99) * 1000, 1) if jobs else None,
    }


def _idle_now() -> bool:
    from agent_bom.api import (
        current_graph_builds,
        exec_read_prewarm,
        finding_reachability_prewarm,
        graph_rollup_prewarm,
        posture_counts_cache,
    )

    with current_graph_builds._QUEUE.lock:
        builds = bool(current_graph_builds._QUEUE.pending)
    worker = exec_read_prewarm._WORKER
    return not (
        builds
        or (worker is not None and worker.is_alive())
        or not graph_rollup_prewarm.wait_idle(0)
        or not finding_reachability_prewarm.wait_idle(0)
        or not posture_counts_cache.wait_for_posture_precompute(0)
    )


def drain_background_work(timeout: float) -> list[str]:
    """Finish every worker a push commit starts; return the ones still busy at the deadline.

    A pushed job reads ``stored`` before its worker records the posture trend
    and schedules warm-ups, and each of those can queue the next. The control
    plane may only be deleted once all of them are idle.
    """
    from concurrent.futures import wait

    from agent_bom.api import (
        current_graph_builds,
        exec_read_prewarm,
        finding_reachability_prewarm,
        graph_rollup_prewarm,
        pipeline,
        posture_counts_cache,
    )

    deadline = time.monotonic() + timeout

    def remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    pipeline.shutdown_scan_executor(wait=True, cancel_futures=False)
    while True:
        busy: list[str] = []
        if not graph_rollup_prewarm.wait_idle(remaining()):
            busy.append("graph rollup warm-up")
        if not finding_reachability_prewarm.wait_idle(remaining()):
            busy.append("finding reachability warm-up")
        with current_graph_builds._QUEUE.lock:
            builds = list(current_graph_builds._QUEUE.pending.values())
        if wait(builds, timeout=remaining()).not_done:
            busy.append("current graph build")
        if not posture_counts_cache.wait_for_posture_precompute(remaining()):
            busy.append("posture precompute")
        worker = exec_read_prewarm._WORKER
        if worker is not None:
            worker.join(remaining())
            if worker.is_alive():
                busy.append("executive read warm-up")
        if busy or _idle_now():
            return busy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--prepare-routes", action="store_true", help="Include the server route warm-up and report its time separately.")
    parser.add_argument("--agents", type=int, default=50)
    parser.add_argument("--seed", type=int, default=2145)
    parser.add_argument("--mode", choices=("async", "sync"), default="async")
    parser.add_argument("--readers", type=int, default=4, help="concurrent probes: one /health plus N-1 /v1/jobs readers")
    parser.add_argument("--health-p99-ms", type=float, default=250.0)
    parser.add_argument("--drain-seconds", type=float, default=600.0, help="bound on finishing post-commit work before cleanup")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="push-bench-") as workdir:
        _configure_environment(workdir)
        try:
            result = asyncio.run(run(args.agents, args.seed, args.mode, args.readers, prepare_routes=args.prepare_routes))
        finally:
            busy = drain_background_work(args.drain_seconds)
        if busy:
            # Deleting the database under a live worker is the failure this drain prevents; never do it.
            print(f"post-commit work still running after {args.drain_seconds:.0f} s: {', '.join(busy)}", file=sys.stderr)
            os._exit(1)
    print(json.dumps(result, sort_keys=True))
    ok = result["ingest_status"] == "stored" and result["jobs_stored"] == 1 and result["health_p99_ms"] < args.health_p99_ms
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
