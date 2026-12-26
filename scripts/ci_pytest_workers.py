#!/usr/bin/env python3
"""Print the pytest-xdist worker count for a CI test selection.

Hosted ubuntu-latest runners for public repositories have 4 vCPUs and 16 GB
(https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
Ordinary selections use every core. A full demo-estate rebuild peaks at about
3.1 GB RSS per worker, and a worker that runs only demo-estate bootstrap tests
grows to about 4.1 GB, so four such workers would exhaust a 16 GB runner.
Selections containing one of the per-test-seed bootstrap modules are capped at
three workers (about 12.3 GB).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable
from pathlib import PurePosixPath

MEMORY_HEAVY_MODULES = frozenset(
    {
        "tests/test_demo_estate_bootstrap.py",
        "tests/test_demo_estate_bootstrap_lifecycle.py",
        "tests/test_demo_estate_bootstrap_restart.py",
        "tests/test_demo_estate_bootstrap_refresh.py",
        "tests/test_demo_estate_bootstrap_live_feeds.py",
        "tests/test_demo_estate_bootstrap_rollover.py",
    }
)
MEMORY_HEAVY_WORKER_CAP = 3


def _available_cpus() -> int | None:
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0))
    return os.cpu_count()


def worker_count(files: Iterable[str], *, cpus: int | None) -> int:
    """Return the worker count for *files* on a runner with *cpus* cores."""
    workers = max(1, cpus or 1)
    selected = {PurePosixPath(path).as_posix().removeprefix("./") for path in files}
    if selected & MEMORY_HEAVY_MODULES:
        workers = min(workers, MEMORY_HEAVY_WORKER_CAP)
    return workers


# These read-only graph suites rebuild the same module-scoped snapshot on
# every worker they touch. Use xdist's file scheduling only on their shards.
SEEDED_READS = frozenset(
    {
        "tests/api/test_graph_node_aggregates.py",
        "tests/test_agent_count_populations.py",
        "tests/test_mcp_graph_agent_parity.py",
        "tests/test_graph_demo_identity_contracts.py",
        "tests/test_graph_export_canonical_parity.py",
        "tests/test_demo_estate_read_parity.py",
        "tests/test_demo_estate_bootstrap_reads.py",
        "tests/test_demo_graph_finding_node_parity.py",
        "tests/test_graph_page_edges_are_not_double_counted.py",
        "tests/test_demo_estate_framework_count_parity.py",
        "tests/test_demo_estate_finding_parity.py",
        "tests/test_seeded_read_contracts.py",
    }
)


# A file scheduler would force every independent per-test rebuild onto
# one worker. Leave those tests available to idle workers instead.
PARALLEL_REBUILDS = MEMORY_HEAVY_MODULES | {
    "tests/test_demo_estate_bootstrap_rebuild.py",
    "tests/test_showcase_graph_seeding.py",
    "tests/test_demo_estate_suppression_parity.py",
}


def distribution(files: Iterable[str]) -> str:
    selected = {PurePosixPath(path).as_posix() for path in files}
    if selected & SEEDED_READS and not selected & PARALLEL_REBUILDS:
        return "loadfile"
    return "worksteal"


def main(argv: list[str]) -> int:
    if argv[:1] == ["--distribution"]:
        print(distribution(argv[1:]))
        return 0
    print(worker_count(argv, cpus=_available_cpus()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
