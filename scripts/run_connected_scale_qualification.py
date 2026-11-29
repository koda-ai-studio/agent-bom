#!/usr/bin/env python3
"""Qualify traversal, concurrent ingest and the UI over a connected estate.

Three workloads against one private API process (own HOME, state dir, port):

* ``traversal`` seeds a connected graph (``scripts/connected_scale_estate.py``)
  through ``save_graph`` -- which derives and stores the attack-path index --
  then times roll-up and drill-down, attack-path pages, impact, traversal
  (``POST /v1/graph/query``), neighbours, scope findings, search and the
  canvas view over HTTP, cold and warm.
* ``ingest`` has several clients push synthetic reports to
  ``/v1/results/push`` with ``Prefer: respond-async`` across tenants while
  readers hit ``/health``, ``/v1/graph?view=canvas`` and ``/v1/findings``;
  every job must land ``stored``, each tenant must see exactly its own jobs
  and identical counts, and no tenant may read another tenant's receipt.
* ``ui`` loads the exported UI in Chromium (Playwright from ``ui/``), routes
  ``/v1/**`` and ``/health`` to the API, and times the investigation page and
  a roll-up drill-down, with the JS heap after each.

One JSON receipt is written; the exit code is non-zero when a budget fails.

    nice python scripts/run_connected_scale_qualification.py --nodes 100000 \\
        --workloads traversal,ingest,ui --out /tmp/connected-100k.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from scripts.connected_scale_api import ApiInstance, quantiles  # noqa: E402

GRAPH_TENANT = "tenant-graph"
GENERATION = "<from first attack-path page>"
INGEST_TENANTS = ("tenant-a", "tenant-b", "tenant-c")


def seed_child(nodes: int, db: Path, landmarks: Path) -> None:
    """Build and persist the estate; runs in its own process so its RSS is its own."""
    import resource
    from datetime import datetime, timezone

    import agent_bom.db.graph_store as db_graph_store
    from agent_bom.api.graph_store import SQLiteGraphStore
    from scripts.connected_scale_estate import build_connected_estate

    derive: dict[str, float] = {}
    original = db_graph_store.prepare_snapshot_paths

    def timed_prepare(graph):  # noqa: ANN001, ANN202
        began = time.perf_counter()
        rows = original(graph)
        derive["seconds"], derive["paths"] = time.perf_counter() - began, len(rows)
        return rows

    db_graph_store.prepare_snapshot_paths = timed_prepare
    began = time.perf_counter()
    graph, marks = build_connected_estate(nodes, tenant_id=GRAPH_TENANT)
    graph.created_at = datetime.now(timezone.utc).isoformat()
    build_seconds = time.perf_counter() - began
    counts = {"nodes": len(graph.nodes), "edges": len(graph.edges)}
    began = time.perf_counter()
    SQLiteGraphStore(db).save_graph(graph)
    save_seconds = time.perf_counter() - began
    landmarks.write_text(
        json.dumps(
            {
                **counts,
                "scan_id": graph.scan_id,
                "landmarks": marks.as_dict(),
                "build_seconds": round(build_seconds, 2),
                "save_seconds_including_path_derivation": round(save_seconds, 2),
                "path_derivation_seconds": round(derive.get("seconds", 0.0), 2),
                "derived_paths": derive.get("paths", 0),
                "peak_rss_mib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 2**20,
                "db_mib": round(db.stat().st_size / 2**20),
            }
        )
    )


def seed(nodes: int, workdir: Path) -> tuple[Path, dict[str, Any]]:
    db, landmarks = workdir / "graph.db", workdir / "landmarks.json"
    env = {**os.environ, "HOME": str(workdir / "seed-home"), "PYTHONPATH": str(ROOT / "src")}
    began = time.monotonic()
    subprocess.run(
        [sys.executable, __file__, "--seed-child", str(nodes), "--seed-db", str(db), "--seed-landmarks", str(landmarks)],
        check=True,
        env=env,
    )
    receipt = json.loads(landmarks.read_text())
    receipt["wall_seconds"] = round(time.monotonic() - began, 1)
    return db, receipt


def _time(client: httpx.Client, method: str, path: str, shed: list[float] | None = None, **kwargs: Any) -> tuple[float, httpx.Response]:
    """Time one request; a load-shed 429 is waited out (``Retry-After``) and recorded, not timed."""
    for _ in range(6):
        began = time.perf_counter()
        response = client.request(method, path, **kwargs)
        elapsed = time.perf_counter() - began
        if response.status_code != 429 or shed is None:
            return elapsed, response
        wait = min(60.0, float(response.headers.get("Retry-After") or 5))
        shed.append(wait)
        time.sleep(wait)
    return elapsed, response


def _shape(body: Any) -> dict[str, Any]:
    """The size of what came back, so a fast empty answer cannot pass as a fast answer."""
    if not isinstance(body, dict):
        return {"items": len(body)} if isinstance(body, list) else {}
    out: dict[str, Any] = {key: len(value) for key, value in body.items() if isinstance(value, list) and value}
    for key in ("total", "count", "affected_count", "truncated", "snapshot_total"):
        if isinstance(body.get(key), (int, bool)):
            out[key] = body[key]
    return out


def traversal_requests(marks: dict[str, str]) -> list[tuple[str, str, str, dict[str, Any]]]:
    account, pkg, cve = marks["account"], marks["vulnerable_hot_package"], marks["hub_cve"]
    return [
        ("rollup_top", "GET", "/v1/graph/rollup", {"params": {"limit": 50}}),
        ("fix_first_view", "GET", "/v1/graph/views/fix-first", {"params": {"limit": 10}}),
        ("rollup_drill_org", "GET", "/v1/graph/rollup", {"params": {"node": marks["org"], "limit": 50}}),
        ("rollup_drill_account", "GET", "/v1/graph/rollup", {"params": {"node": account, "limit": 50}}),
        ("attack_paths_first_page", "GET", "/v1/graph/attack-paths", {"params": {"limit": 50}}),
        (
            "attack_paths_deep_page",
            "GET",
            "/v1/graph/attack-paths",
            {"params": {"limit": 50, "offset": 5000, "snapshot_generation": GENERATION}},
        ),
        ("impact_hot_package", "GET", "/v1/graph/impact", {"params": {"node": pkg}}),
        ("impact_hub_cve", "GET", "/v1/graph/impact", {"params": {"node": cve}}),
        ("paths_from_agent", "GET", "/v1/graph/paths", {"params": {"source_id": marks["agent"], "max_depth": 4}}),
        ("traverse_from_account", "POST", "/v1/graph/query", {"json": {"roots": [account], "max_depth": 4}}),
        ("traverse_reverse_from_cve", "POST", "/v1/graph/query", {"json": {"roots": [cve], "direction": "reverse", "max_depth": 6}}),
        ("neighbors_hot_package", "GET", "/v1/graph/node-neighbors", {"params": {"node_id": pkg, "limit": 24}}),
        ("scope_findings_account", "GET", "/v1/graph/scope-findings", {"params": {"node_id": account, "limit": 20}}),
        ("scope_findings_org", "GET", "/v1/graph/scope-findings", {"params": {"node_id": marks["org"], "limit": 20}}),
        ("search", "GET", "/v1/graph/search", {"params": {"q": "lib-00000"}}),
        ("canvas_view", "GET", "/v1/graph", {"params": {"view": "canvas"}}),
        ("graph_page", "GET", "/v1/graph", {"params": {"limit": 500}}),
    ]


def run_traversal(api: ApiInstance, marks: dict[str, str], *, warm_reps: int, budget_ms: float) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    with httpx.Client(base_url=api.base_url, headers=api.headers(GRAPH_TENANT), timeout=600) as client:
        for name, method, path, kwargs in traversal_requests(marks):
            if kwargs.get("params", {}).get("snapshot_generation") == GENERATION:
                generation = client.get("/v1/graph/attack-paths", params={"limit": 1}).json().get("snapshot_generation")
                kwargs = {"params": {**kwargs["params"], "snapshot_generation": generation}}
            api.rss.reset()
            shed: list[float] = []
            cold, response = _time(client, method, path, shed, **kwargs)
            warm = [_time(client, method, path, shed, **kwargs)[0] for _ in range(warm_reps)]
            body = response.json() if response.headers.get("content-type", "").startswith("application/json") else None
            rows.append(
                {
                    "request": name,
                    "status": response.status_code,
                    "cold_ms": round(cold * 1000, 1),
                    "warm": quantiles(warm),
                    "bytes": len(response.content),
                    "returned": _shape(body),
                    "peak_rss_mib": round(api.rss.peak_bytes / 2**20),
                    "load_shed_429s": len(shed),
                    "load_shed_wait_s": round(sum(shed), 1),
                    "detail": body.get("detail") if isinstance(body, dict) and response.status_code >= 400 else None,
                }
            )
            print(json.dumps(rows[-1]), file=sys.stderr, flush=True)
    failed = [r["request"] for r in rows if r["status"] != 200 or (r["warm"].get("p95_ms") or 0) > budget_ms]
    return {"requests": rows, "warm_p95_budget_ms": budget_ms, "over_budget_or_failed": failed}


def _push_body(agents: int, seed_value: int, tenant: str) -> bytes:
    from scripts.generate_graph_benchmark_estate import generate_estate

    report, _summary = generate_estate(agents=agents, seed=seed_value, vulnerable_package_rate=0.08)
    report = {key: value for key, value in report.items() if key in {"agents", "blast_radius", "summary"}}
    report.update({"source_id": f"qual-{seed_value}", "scan_id": f"qual-{tenant}-{seed_value}"})
    return json.dumps(report).encode()


def run_ingest(api: ApiInstance, *, clients: int, pushes: int, agents: int, readers: int, timeout: float) -> dict[str, Any]:
    stop = threading.Event()
    reads: dict[str, list[float]] = {"health": [], "canvas": [], "findings": []}
    errors: dict[str, int] = {}
    lock = threading.Lock()

    def note_error(key: str) -> None:
        with lock:
            errors[key] = errors.get(key, 0) + 1

    def reader(index: int) -> None:
        tenants = (GRAPH_TENANT, *INGEST_TENANTS)
        plan = (("health", "/health", {}), ("canvas", "/v1/graph", {"view": "canvas"}), ("findings", "/v1/findings", {"limit": 50}))
        step = index
        with httpx.Client(base_url=api.base_url, timeout=60) as client:
            while not stop.is_set():
                key, path, params = plan[step % len(plan)]
                tenant = tenants[step % len(tenants)]
                step += 1
                began = time.perf_counter()
                try:
                    response = client.get(path, params=params, headers=api.headers(tenant))
                except httpx.HTTPError:
                    note_error(f"read_{key}_transport")
                    continue
                elapsed = time.perf_counter() - began
                with lock:
                    reads[key].append(elapsed)
                if response.status_code != 200:
                    note_error(f"read_{key}_{response.status_code}")
                stop.wait(0.05)

    # Each tenant pushes the same seeds, so their stored counts must agree exactly.
    plan = [
        (INGEST_TENANTS[c % len(INGEST_TENANTS)], 9000 + (c // len(INGEST_TENANTS)) * pushes + p)
        for c in range(clients)
        for p in range(pushes)
    ]
    bodies = {(tenant, seed_value): _push_body(agents, seed_value, tenant) for tenant, seed_value in plan}

    def push(item: tuple[str, int]) -> dict[str, Any]:
        tenant, seed_value = item
        headers = {**api.headers(tenant), "Content-Type": "application/json", "Prefer": "respond-async"}
        with httpx.Client(base_url=api.base_url, timeout=timeout) as client:
            began = time.perf_counter()
            response = client.post("/v1/results/push", content=bodies[item], headers=headers)
            admitted = time.perf_counter() - began
            receipt = response.json() if response.status_code < 500 else {}
            while (
                response.status_code == 202 and receipt.get("status") not in {"stored", "failed"} and time.perf_counter() - began < timeout
            ):
                time.sleep(0.25)
                receipt = client.get(receipt["status_url"], headers=api.headers(tenant)).json()
            return {
                "tenant": tenant,
                "seed": seed_value,
                "status_code": response.status_code,
                "status": receipt.get("status"),
                "job_id": receipt.get("job_id"),
                "admit_ms": round(admitted * 1000, 1),
                "committed_seconds": round(time.perf_counter() - began, 2),
            }

    api.rss.reset()
    reader_threads = [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(readers)]
    for thread in reader_threads:
        thread.start()
    began = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        results = list(pool.map(push, plan))
    wall = time.monotonic() - began
    stop.set()
    for thread in reader_threads:
        thread.join()
    return {
        "clients": clients,
        "pushes": len(plan),
        "agents_per_push": agents,
        "body_mib_each": round(sum(len(b) for b in bodies.values()) / len(bodies) / 2**20, 2),
        "wall_seconds": round(wall, 1),
        "pushes_per_minute": round(len(plan) / wall * 60, 1),
        "statuses": {s: sum(1 for r in results if r["status"] == s) for s in {r["status"] for r in results}},
        "admit": quantiles([r["admit_ms"] / 1000 for r in results]),
        "commit": quantiles([r["committed_seconds"] for r in results]),
        "reads": {key: quantiles(values) for key, values in reads.items()},
        "read_errors": errors,
        "peak_rss_mib": round(api.rss.peak_bytes / 2**20),
        "isolation": verify_isolation(api, results),
    }


def verify_isolation(api: ApiInstance, results: list[dict[str, Any]]) -> dict[str, Any]:
    """Each tenant sees its own jobs and identical counts; foreign receipts are 404."""
    per_tenant: dict[str, Any] = {}
    leaks: list[str] = []
    with httpx.Client(base_url=api.base_url, timeout=120) as client:
        for tenant in INGEST_TENANTS:
            mine = {r["job_id"] for r in results if r["tenant"] == tenant}
            jobs = client.get("/v1/jobs", params={"limit": 500}, headers=api.headers(tenant)).json()
            listed = {job.get("job_id") for job in jobs.get("jobs", [])} if isinstance(jobs, dict) else set()
            findings = client.get("/v1/findings", params={"limit": 1}, headers=api.headers(tenant)).json()
            per_tenant[tenant] = {
                "pushed": len(mine),
                "jobs_listed": len(listed),
                "foreign_jobs_listed": len(listed - mine),
                "findings_total": findings.get("total"),
            }
            for other in results:
                if other["tenant"] != tenant:
                    status = client.get(f"/v1/results/push/{other['job_id']}", headers=api.headers(tenant)).status_code
                    if status != 404:
                        leaks.append(f"{tenant} read {other['tenant']} receipt: {status}")
                    break
    totals = {v["findings_total"] for v in per_tenant.values()}
    return {
        "per_tenant": per_tenant,
        "cross_tenant_receipt_leaks": leaks,
        "counts_agree": len(totals) == 1 and None not in totals,
        "ok": not leaks
        and len(totals) == 1
        and None not in totals
        and all(v["jobs_listed"] == v["pushed"] and v["foreign_jobs_listed"] == 0 for v in per_tenant.values()),
    }


def run_ui(api: ApiInstance, marks: dict[str, str], *, ui_dist: Path, out_dir: Path) -> dict[str, Any]:
    probe = ROOT / "scripts" / "connected_scale_ui_probe.mjs"
    out_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "QUAL_API": api.base_url,
        "QUAL_UI_DIST": str(ui_dist),
        "QUAL_HEADERS": json.dumps(api.headers(GRAPH_TENANT)),
        "QUAL_MARKS": json.dumps(marks),
        "QUAL_OUT": str(out_dir),
    }
    with httpx.Client(base_url=api.base_url, headers=api.headers(GRAPH_TENANT), timeout=600) as client:
        shed: list[float] = []
        _time(client, "GET", "/v1/graph/search", shed, params={"q": "agent"})
    api.rss.reset()
    completed = subprocess.run(["node", str(probe)], cwd=ROOT / "ui", env=env, capture_output=True, text=True, timeout=900)
    if completed.returncode != 0:
        return {"error": completed.stderr[-2000:] or completed.stdout[-2000:]}
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    result["api_peak_rss_mib"] = round(api.rss.peak_bytes / 2**20)
    result["waited_for_load_shed_s"] = round(sum(shed), 1)
    return result


def machine() -> dict[str, Any]:
    import psutil

    brand = ""
    if sys.platform == "darwin":
        brand = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
    return {
        "platform": platform.platform(),
        "cpu": brand or platform.processor(),
        "cores": os.cpu_count(),
        "memory_gib": round(psutil.virtual_memory().total / 2**30),
        "python": platform.python_version(),
        "load_at_start": os.getloadavg(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nodes", type=int, default=100_000)
    parser.add_argument("--workloads", default="traversal,ingest,ui")
    parser.add_argument("--out", type=Path, required=False)
    parser.add_argument("--warm-reps", type=int, default=3)
    parser.add_argument("--traversal-p95-ms", type=float, default=2000.0)
    parser.add_argument("--ingest-clients", type=int, default=6)
    parser.add_argument("--ingest-pushes", type=int, default=2, help="pushes per client")
    parser.add_argument("--ingest-agents", type=int, default=200, help="agents in each pushed report")
    parser.add_argument("--readers", type=int, default=3)
    parser.add_argument("--read-p95-ms", type=float, default=2000.0)
    parser.add_argument("--ui-dist", type=Path, default=ROOT / "ui" / "out", help="NEXT_EXPORT=1 build output")
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    parser.add_argument("--reuse", type=Path, help="work directory a previous --keep run seeded; skips seeding")
    parser.add_argument("--seed-child", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--seed-db", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--seed-landmarks", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.seed_child:
        seed_child(args.seed_child, args.seed_db, args.seed_landmarks)
        return 0

    workloads = {w.strip() for w in args.workloads.split(",") if w.strip()}
    receipt: dict[str, Any] = {"nodes_requested": args.nodes, "machine": machine(), "workloads": sorted(workloads)}
    workdir = Path(tempfile.mkdtemp(prefix="connected-scale-"))
    failures: list[str] = []
    try:
        if args.reuse:
            db, receipt["seed"] = args.reuse / "graph.db", {**json.loads((args.reuse / "landmarks.json").read_text()), "reused": True}
        else:
            db, receipt["seed"] = seed(args.nodes, workdir)
        marks = receipt["seed"]["landmarks"]
        print(json.dumps({"seed": receipt["seed"]}), file=sys.stderr, flush=True)
        if args.reuse:
            subprocess.run(["rm", "-rf", str(args.reuse / "api")], check=True)
        api = ApiInstance((args.reuse or workdir) / "api", db)
        try:
            receipt["api_ready_seconds"] = round(api.wait_ready(), 1)
            if "traversal" in workloads:
                receipt["traversal"] = run_traversal(api, marks, warm_reps=args.warm_reps, budget_ms=args.traversal_p95_ms)
                failures += [f"traversal:{name}" for name in receipt["traversal"]["over_budget_or_failed"]]
            if "ingest" in workloads:
                ingest = run_ingest(
                    api,
                    clients=args.ingest_clients,
                    pushes=args.ingest_pushes,
                    agents=args.ingest_agents,
                    readers=args.readers,
                    timeout=1800,
                )
                receipt["ingest"] = ingest
                if ingest["statuses"] != {"stored": ingest["pushes"]}:
                    failures.append("ingest:not_all_stored")
                if not ingest["isolation"]["ok"]:
                    failures.append("ingest:isolation")
                failures += [f"ingest:read_{k}" for k, v in ingest["reads"].items() if (v.get("p95_ms") or 0) > args.read_p95_ms]
                if ingest["read_errors"]:
                    failures.append("ingest:read_errors")
            if "ui" in workloads:
                receipt["ui"] = run_ui(api, marks, ui_dist=args.ui_dist, out_dir=workdir / "ui")
                failures += [f"ui:{f}" for f in receipt["ui"].get("failures", [])] + (["ui:error"] if "error" in receipt["ui"] else [])
        finally:
            receipt["api"] = api.stop()
    finally:
        receipt["failures"] = failures
        receipt["machine"]["load_at_end"] = os.getloadavg()
        receipt["workdir"] = str(workdir) if args.keep else None
        if not args.keep:
            subprocess.run(["rm", "-rf", str(workdir)], check=False)
    text = json.dumps(receipt, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(text + "\n")
    print(text)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
