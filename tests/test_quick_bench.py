"""The reviewer benchmark builds a connected estate and its blast radius really fans out."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _quick_bench():
    spec = importlib.util.spec_from_file_location("quick_bench", ROOT / "scripts" / "bench" / "quick_bench.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_graph_engine_reports_a_shared_package_blast_radius_across_agents():
    result = _quick_bench().graph_engine(2_600)
    assert 1_000 <= result["nodes"] <= 5_000
    assert result["edges"] > result["nodes"]
    # A CVE in a popular package reaches more than the one server that would own an unshared package.
    assert result["blast_affected_nodes"] > 3
    assert 0 <= result["blast_p50_ms"] <= result["blast_p95_ms"]
