"""Run from the repository root with python -m scripts.bench.dashboard_reads.

Measures in-process HTTP through the seeded SQLite demo, including server
serialization. Seed startup and client JSON parsing are outside the timer.
"""

from __future__ import annotations

import os
import statistics
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

_GROUPED = "/v1/findings?limit=25&offset=0&group_occurrences=true&approximate_total=true&include_facets=true&window_days=90"
_READS = {
    "Findings": (_GROUPED + "&sort=severity&lane=vulnerabilities", "total"),
    "Remediation": ("/v1/findings/remediation", "source_findings"),
    "Path context": ("/v1/findings/context-summary", "count"),
    "All findings": (_GROUPED + "&sort=effective_reach", "total"),
}


def main() -> None:
    samples: dict[str, list[float]] = {key: [] for key in _READS}
    counts: dict[str, int] = {}
    # Keep operator credentials, external databases and local state out of the
    # fixture. The test client runs entirely in this process with no listener.
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"HOME": tmp, "PATH": os.environ.get("PATH", "")}, clear=True):
        os.environ["AGENT_BOM_ALLOW_UNAUTHENTICATED_API"] = "1"
        os.environ["AGENT_BOM_NO_AUTH_ROLE"] = "admin"
        os.environ["AGENT_BOM_STATE_DIR"] = tmp
        from tests._demo_estate_fixtures import seeded_demo_estate

        with pytest.MonkeyPatch.context() as mp, seeded_demo_estate(mp, Path(tmp)) as client:
            for _ in range(11):
                for key, (url, field) in _READS.items():
                    start = time.perf_counter()
                    response = client.get(url)
                    samples[key].append((time.perf_counter() - start) * 1000)
                    response.raise_for_status()
                    count = response.json()[field]
                    if not count or counts.setdefault(key, count) != count:
                        raise RuntimeError(f"{key} returned an empty or inconsistent sample")

    print("Read             Count   First (ms)   Median of 10 warm reads (ms)")
    for key, times in samples.items():
        print(f"{key:16} {counts[key]:5}   {times[0]:10.1f}   {statistics.median(times[1:]):10.1f}")


if __name__ == "__main__":
    main()
