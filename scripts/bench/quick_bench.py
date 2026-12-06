#!/usr/bin/env python3
"""One-minute local benchmark: CLI cold start, an offline demo scan, and the in-process graph engine.

Needs only an installed ``agent-bom`` (no network, database or server):

    python scripts/bench/quick_bench.py            # 100k-node graph
    python scripts/bench/quick_bench.py --nodes 500000 --json

The graph numbers measure the in-memory engine that a scan uses. Stored-API
latency at 10^6 nodes is measured separately; see docs/PERFORMANCE_BENCHMARKS.md.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def _cli() -> list[str]:
    exe = shutil.which("agent-bom")
    return [exe] if exe else [sys.executable, "-m", "agent_bom"]


def cold_start(runs: int) -> float:
    """Median wall seconds for ``agent-bom --help``."""
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        subprocess.run([*_cli(), "--help"], capture_output=True, check=True)
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def demo_scan() -> dict[str, float]:
    """Wall seconds, CPU seconds and peak RSS of ``scan --demo --offline`` in a throwaway home."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home, "AGENT_BOM_SKIP_UPDATE_CHECK": "1"}
        start = time.perf_counter()
        # Exit 1 is the scan's verdict on the labelled sample's findings, not a failure.
        done = subprocess.run([*_cli(), "scan", "--demo", "--offline", "-q"], capture_output=True, env=env)
        wall = time.perf_counter() - start
    if done.returncode not in (0, 1):
        raise SystemExit(f"demo scan failed with exit code {done.returncode}")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    peak_kib = after.ru_maxrss / (1024 if sys.platform == "darwin" else 1)
    return {
        "wall_s": wall,
        "cpu_s": (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime),
        "peak_rss_mib": peak_kib / 1024,
    }


def graph_engine(nodes: int) -> dict[str, float]:
    """Build an agent → server → package → CVE estate of about ``nodes`` nodes and time two reach queries."""
    from agent_bom.graph.container import UnifiedGraph
    from agent_bom.graph.edge import UnifiedEdge
    from agent_bom.graph.node import UnifiedNode
    from agent_bom.graph.types import EntityType as E
    from agent_bom.graph.types import RelationshipType as R

    # Each agent runs 2 servers with 8 packages each. Half of every server's packages come from a shared pool
    # of 200 popular packages, as in a real estate, so one CVE in a popular package reaches many agents.
    agents = max(1, nodes // 26)
    popular = 200
    graph = UnifiedGraph()

    def add_package(package: str) -> None:
        if graph.has_node(package):
            return
        graph.add_node(UnifiedNode(id=package, entity_type=E.PACKAGE, label=package))
        for v in range(2):
            cve = f"cve:{package}:{v}"
            graph.add_node(UnifiedNode(id=cve, entity_type=E.VULNERABILITY, label=cve, severity="high"))
            graph.add_edge(UnifiedEdge(source=package, target=cve, relationship=R.VULNERABLE_TO))

    start = time.perf_counter()
    for a in range(agents):
        agent = f"agent:{a}"
        graph.add_node(UnifiedNode(id=agent, entity_type=E.AGENT, label=agent))
        for s in range(2):
            server = f"server:{a}:{s}"
            graph.add_node(UnifiedNode(id=server, entity_type=E.SERVER, label=server))
            graph.add_edge(UnifiedEdge(source=agent, target=server, relationship=R.USES))
            for p in range(8):
                package = f"pkg:popular:{(a * 7 + s * 3 + p) % popular}" if p < 4 else f"pkg:{a}:{s}:{p}"
                add_package(package)
                graph.add_edge(UnifiedEdge(source=server, target=package, relationship=R.DEPENDS_ON))
    build_s = time.perf_counter() - start

    def timed(query, ids: list[str]) -> list[float]:
        samples = []
        for node_id in ids:
            started = time.perf_counter()
            query(node_id)
            samples.append((time.perf_counter() - started) * 1000)
        return sorted(samples)

    reach = timed(lambda node: graph.reachable_from(node, max_depth=4), [f"agent:{i * agents // 200}" for i in range(200)])
    probes = [f"cve:pkg:popular:{i % popular}:0" for i in range(50)]
    blast = timed(lambda node: graph.impact_of(node, max_depth=4), probes)
    fan_out = graph.impact_of(probes[0], max_depth=4)["affected_count"]
    return {
        "nodes": len(graph.nodes),
        "edges": sum(len(edges) for edges in graph.adjacency.values()),
        "build_s": build_s,
        "reach_p50_ms": reach[len(reach) // 2],
        "reach_p95_ms": reach[int(len(reach) * 0.95) - 1],
        "blast_p50_ms": blast[len(blast) // 2],
        "blast_p95_ms": blast[int(len(blast) * 0.95) - 1],
        "blast_affected_nodes": fan_out,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nodes", type=int, default=100_000, help="approximate graph size (default 100000)")
    parser.add_argument("--runs", type=int, default=5, help="cold-start samples (default 5)")
    parser.add_argument("--json", action="store_true", help="print one JSON object instead of a table")
    args = parser.parse_args()

    result = {
        "host": f"{platform.system()} {platform.machine()} · Python {platform.python_version()} · {os.cpu_count()} CPUs",
        "cold_start_s": cold_start(args.runs),
        "demo_scan": demo_scan(),
        "graph": graph_engine(args.nodes),
    }
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    scan, graph = result["demo_scan"], result["graph"]
    rows = [
        (f"CLI cold start (--help, median of {args.runs})", f"{result['cold_start_s']:.2f} s"),
        (
            "Offline demo scan (5 agents, 23 packages)",
            f"{scan['wall_s']:.2f} s wall · {scan['cpu_s']:.2f} s CPU · {scan['peak_rss_mib']:.0f} MiB peak",
        ),
        (f"Graph build ({graph['nodes']:,} nodes, {graph['edges']:,} edges)", f"{graph['build_s']:.2f} s"),
        ("What can one agent reach? (depth 4)", f"p50 {graph['reach_p50_ms']:.2f} ms · p95 {graph['reach_p95_ms']:.2f} ms"),
        (
            f"Blast radius of a popular package's CVE ({graph['blast_affected_nodes']:,} affected)",
            f"p50 {graph['blast_p50_ms']:.1f} ms · p95 {graph['blast_p95_ms']:.1f} ms",
        ),
    ]
    width = max(len(label) for label, _ in rows)
    print(f"agent-bom quick benchmark · {result['host']}")
    for label, value in rows:
        print(f"  {label.ljust(width)}  {value}")
    print("  Stored-API numbers at 10^6 nodes: docs/PERFORMANCE_BENCHMARKS.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
