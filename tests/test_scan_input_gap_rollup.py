"""Skipped-input warnings log at DEBUG and reach the console as one rolled-up line."""

import io
import logging
from types import SimpleNamespace

import pytest
from rich.console import Console

from agent_bom.coverage import is_scan_input_gap, record_scan_input_warning
from agent_bom.graph import kubernetes_context
from agent_bom.output import console_summary
from agent_bom.output.graph_coverage_panel import print_scan_input_gaps, scan_input_gap_line
from agent_bom.scanners import state


@pytest.fixture(autouse=True)
def _clean_state():
    state.consume_coverage_warnings()
    yield
    state.consume_coverage_warnings()


def test_skipped_input_logs_at_debug_and_stays_in_the_report(caplog):
    with caplog.at_level(logging.DEBUG, logger="agent_bom.coverage"):
        record_scan_input_warning(scanner="ast", path="big.py", reason="file_too_large", detail="over the size bound")
    assert [r.levelno for r in caplog.records if "Input not scanned" in r.getMessage()] == [logging.DEBUG]
    [warning] = state.peek_coverage_warnings()
    assert is_scan_input_gap(warning)
    assert warning["reason"] == "file_too_large"


def test_rollup_line_counts_by_reason():
    warnings = [
        *({"kind": "scan_input_gap", "reason": "file_too_large", "release": f"ast:{i}"} for i in range(12)),
        *({"kind": "scan_input_gap", "reason": "unsafe_chart_input", "release": f"helm:{i}"} for i in range(3)),
        {"reason": "eol_release", "release": "debian:9"},
    ]
    line = scan_input_gap_line(warnings)
    assert line is not None
    assert "15 input(s) not scanned (12 file_too_large, 3 unsafe_chart_input)" in line
    assert scan_input_gap_line([{"reason": "eol_release"}]) is None


def test_rollup_prints_once_and_the_vulnerability_panel_skips_input_gaps(monkeypatch):
    out = io.StringIO()
    con = Console(file=out, width=200)
    warnings = [{"kind": "scan_input_gap", "reason": "file_too_large", "release": f"ast:{i}", "detail": "d"} for i in range(4)]
    print_scan_input_gaps(con, warnings)
    monkeypatch.setattr(console_summary, "_console", lambda: con)
    console_summary._print_coverage_warnings(SimpleNamespace(coverage_warnings=warnings))
    text = out.getvalue()
    assert text.count("input(s) not scanned") == 1
    assert "Incomplete vulnerability coverage" not in text


def test_malformed_kubernetes_records_log_at_debug(caplog):
    with caplog.at_level(logging.DEBUG, logger=kubernetes_context.logger.name):
        kubernetes_context._records({"services": [{"namespace": "a"}]}, "services", ("namespace", "name", "uid"))
    levels = [r.levelno for r in caplog.records if "malformed Kubernetes" in r.getMessage()]
    assert levels == [logging.DEBUG]


@pytest.mark.parametrize("quiet", [False, True])
def test_scan_pipeline_prints_the_rollup_for_every_output_format(quiet):
    from agent_bom.cli.agents.scan_pipeline.late import _summarize_model_supply_chain

    out = io.StringIO()
    record_scan_input_warning(scanner="ast", path="a.py", reason="source_size_limit", detail="too big")
    record_scan_input_warning(scanner="ast", path="b.py", reason="source_size_limit", detail="too big")
    report = SimpleNamespace(
        coverage_warnings=[], model_files=[], model_provenance=[], model_hash_verification_data=None, model_manifests=[]
    )
    st = SimpleNamespace(report=report, con=Console(file=out, width=200), ctx=SimpleNamespace(_browser_ext_results=None))
    opts = SimpleNamespace(quiet=quiet)
    _summarize_model_supply_chain(opts, st)
    assert len(report.coverage_warnings) == 2
    if quiet:
        assert out.getvalue() == ""
    else:
        assert out.getvalue().count("2 input(s) not scanned (2 source_size_limit)") == 1
