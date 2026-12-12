from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
import pytest
from click import ClickException
from click.testing import CliRunner

from agent_bom.cli import main
from agent_bom.output.report_packing import expand_report

ROOT = Path(__file__).resolve().parents[1]
DURABLE_LOCAL_CONTROL_PLANE = "agent-bom serve --persist ~/.agent-bom/control-plane.db"
LOCAL_ANALYST_CONTROL_PLANE = f"AGENT_BOM_NO_AUTH_ROLE=analyst {DURABLE_LOCAL_CONTROL_PLANE}"


@pytest.fixture()
def _fake_scan(monkeypatch):
    """Capture the scan subprocess instead of running a real scan."""

    class CapturedScanCalls(list[list[str]]):
        environments: list[dict[str, str] | None]

        def __init__(self) -> None:
            super().__init__()
            self.environments = []

    calls = CapturedScanCalls()

    def fake_run(args, check=False, **kwargs):  # noqa: ANN001, ANN003
        calls.append(list(args))
        calls.environments.append(kwargs.get("env"))
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr("agent_bom.cli._quickstart._resolve_agent_bom", lambda: "agent-bom")
    monkeypatch.setattr("agent_bom.cli._quickstart.subprocess.run", fake_run)
    monkeypatch.setattr(
        "agent_bom.cli._quickstart._verify_persisted_graph",
        lambda **kwargs: {"scan_id": "fake-scan-id", "nodes": 3, "edges": 2},
    )
    monkeypatch.setattr("agent_bom.cli._quickstart._persist_completed_scan", lambda *args: None)
    return calls


def test_quickstart_dry_run_offline_prints_local_next_steps(monkeypatch):
    monkeypatch.delenv("AGENT_BOM_STATE_DIR", raising=False)
    result = CliRunner().invoke(main, ["quickstart", "--dry-run", "--offline"])

    assert result.exit_code == 0
    assert "agent-bom quickstart" in result.output
    assert "agent-bom scan --demo --offline" in result.output
    assert "agent-bom quickstart --write-sample --sample-dir agent-bom-first-run" in result.output
    assert "agent-bom scan --inventory agent-bom-first-run/inventory.json -p agent-bom-first-run --offline" in result.output
    assert f"{LOCAL_ANALYST_CONTROL_PLANE} --host 127.0.0.1 --port 8422" in result.output
    assert "http://127.0.0.1:8422/docs" in result.output
    assert "agent-bom[all]" in result.output
    assert "MLflow remains separate" in result.output


def test_quickstart_write_sample_creates_first_run_stack(tmp_path):
    sample_dir = tmp_path / "sample"

    result = CliRunner().invoke(main, ["quickstart", "--write-sample", "--sample-dir", str(sample_dir), "--offline"])

    assert result.exit_code == 0
    assert (sample_dir / "inventory.json").exists()
    assert "Wrote " in result.output
    assert f"agent-bom scan --inventory {sample_dir / 'inventory.json'} -p {sample_dir} --offline" in result.output


def test_quickstart_rejects_write_sample_dry_run():
    result = CliRunner().invoke(main, ["quickstart", "--dry-run", "--write-sample"])

    assert result.exit_code != 0
    assert "--dry-run cannot be combined with --write-sample" in result.output


def test_quickstart_rejects_dry_run_with_run():
    result = CliRunner().invoke(main, ["quickstart", "--dry-run", "--run"])

    assert result.exit_code != 0
    assert "--dry-run cannot be combined with --run" in result.output


def test_quickstart_run_scans_with_context_graph_and_seeds_policy(tmp_path, _fake_scan, monkeypatch):
    sample_dir = tmp_path / "stack"
    monkeypatch.delenv("AGENT_BOM_DB", raising=False)
    monkeypatch.delenv("AGENT_BOM_STATE_DIR", raising=False)

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code == 0, result.output
    # sample written
    assert (sample_dir / "inventory.json").exists()
    # scan invoked with --context-graph (graph persistence) and --offline
    assert len(_fake_scan) == 1
    scan_args = _fake_scan[0]
    assert scan_args[1] == "agents"
    assert "--context-graph" in scan_args
    assert "--offline" in scan_args
    assert "--scan-prompts" in scan_args
    assert scan_args[scan_args.index("--agent-project") + 1] == str(sample_dir)
    assert scan_args[scan_args.index("--ai-inventory") + 1] == str(sample_dir)
    assert "--no-scan" in scan_args
    assert "-o" in scan_args
    assert str(sample_dir / "agent-bom-report.json") in scan_args
    assert str(sample_dir / "inventory.json") in scan_args
    scan_env = _fake_scan.environments[0]
    assert scan_env is not None
    assert scan_env["AGENT_BOM_DB"] == str(Path.home() / ".agent-bom" / "control-plane.db")
    # secure-by-default gateway baseline seeded and valid
    policy_path = sample_dir / "gateway-baseline-policy.json"
    assert policy_path.exists()
    policy = json.loads(policy_path.read_text())
    assert policy["mode"] == "audit"
    assert policy["rules"]
    # handoff printed
    assert "Onboarding complete" in result.output
    assert "/security-graph" in result.output
    # A loopback serve mints a dev key the dashboard uses with the analyst role; disabling auth is not needed.
    assert f"{LOCAL_ANALYST_CONTROL_PLANE} --host 127.0.0.1 --port 8422\n" in result.output
    assert "--allow-insecure-no-auth" not in result.output
    assert "--api-key <key>" in result.output
    assert "--from-control-plane http://127.0.0.1:8422" in result.output
    assert "upstreams.yaml" not in result.output
    assert "Run the gateway baseline (audit):" in result.output


@pytest.mark.parametrize("offline", [True, False])
def test_executed_quickstart_without_the_ui_extra_hands_off_one_working_command(tmp_path, _fake_scan, monkeypatch, offline):
    """A base PyPI install gets a single command that brings the dashboard extra with it."""
    import importlib.util

    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util, "find_spec", lambda name, *a, **k: None if name in {"fastapi", "uvicorn"} else real_find_spec(name, *a, **k)
    )
    args = ["quickstart", "--run", "--sample-dir", str(tmp_path / "sample")]
    if offline:
        args.append("--offline")
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    command = next(line.strip() for line in result.output.splitlines() if " serve --persist " in line)
    assert "AGENT_BOM_NO_AUTH_ROLE=analyst uvx --from 'agent-bom[ui" in command
    assert " agent-bom serve --persist " in command and command.endswith("--host 127.0.0.1 --port 8422")
    assert "Security graph: http://127.0.0.1:8422/security-graph?" in result.output
    assert "rerun with --open" in result.output


def test_executed_quickstart_with_the_ui_extra_uses_the_installed_command(tmp_path, _fake_scan):
    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(tmp_path / "sample")])

    assert result.exit_code == 0, result.output
    assert "uvx" not in result.output
    assert "pip install 'agent-bom[ui]'" not in result.output


def test_quickstart_open_starts_the_server_on_the_verified_databases_and_opens_the_graph(tmp_path, _fake_scan, monkeypatch):
    from unittest.mock import patch

    monkeypatch.delenv("AGENT_BOM_NO_AUTH_ROLE", raising=False)
    monkeypatch.setenv("AGENT_BOM_DB", str(tmp_path / "cp.db"))
    served: dict[str, object] = {}
    opened: list[tuple[str, str, int]] = []

    def fake_serve_callback(**kwargs):  # noqa: ANN003
        import os

        served.update(kwargs)
        served["role"] = os.environ.get("AGENT_BOM_NO_AUTH_ROLE")

    from agent_bom.cli._server import serve_cmd

    with (
        patch.object(serve_cmd, "callback", fake_serve_callback),
        patch("agent_bom.cli._ui_handoff.open_browser_when_ready", lambda url, host, port: opened.append((url, host, port))),
    ):
        result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--open", "--sample-dir", str(tmp_path / "s")])

    assert result.exit_code == 0, result.output
    assert served["persist"] == str(tmp_path / "cp.db")
    assert served["host"] == "127.0.0.1" and served["port"] == 8422
    assert served["role"] == "analyst"
    assert opened == [("http://127.0.0.1:8422/security-graph?lens=lineage&scan=fake-scan-id", "127.0.0.1", 8422)]


@pytest.mark.parametrize("offline", [True, False])
def test_quickstart_handoff_identifies_artifact_scope_and_snapshot(tmp_path, _fake_scan, monkeypatch, offline):
    from urllib.parse import parse_qs, urlsplit

    scan_id = "scan /one?&next=other"
    monkeypatch.setattr(
        "agent_bom.cli._quickstart._verify_persisted_graph",
        lambda **kwargs: {"scan_id": scan_id, "nodes": 3, "edges": 2},
    )
    sample_dir = tmp_path / "sample with spaces"
    args = ["quickstart", "--run", "--sample-dir", str(sample_dir), "--port", "8522"]
    if offline:
        args.append("--offline")
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert f"JSON report: {(sample_dir / 'agent-bom-report.json').resolve()}" in result.output
    graph_url = next(line.split("Security graph: ", 1)[1] for line in result.output.splitlines() if "Security graph: " in line)
    assert urlsplit(graph_url).netloc == "127.0.0.1:8522"
    assert parse_qs(urlsplit(graph_url).query) == {"lens": ["lineage"], "scan": [scan_id]}
    assert "Sample evidence; this does not assess your environment." in result.output
    if offline:
        assert "Package-CVE lookup: skipped (offline inventory); zero CVEs is not a clean verdict." in result.output
    else:
        assert "Package-CVE lookup: requested; inspect scan_run and coverage_warnings in the JSON report." in result.output
    assert "agent-bom quickstart --project . --dry-run" in result.output
    assert "agent-bom quickstart --project . --run" in result.output
    assert "private evidence directory" in result.output
    assert "project files stay read-only" in result.output


def test_quickstart_run_prints_the_configured_control_plane_database(tmp_path, _fake_scan, monkeypatch):
    sample_dir = tmp_path / "stack"
    control_plane_db = tmp_path / "configured-control-plane.db"
    monkeypatch.setenv("AGENT_BOM_DB", str(control_plane_db))

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code == 0, result.output
    assert f"agent-bom serve --persist {control_plane_db}" in result.output
    assert "--persist ~/.agent-bom/control-plane.db" not in result.output


def test_quickstart_run_preserves_a_separate_configured_graph_database(tmp_path, _fake_scan, monkeypatch):
    sample_dir = tmp_path / "stack"
    control_plane_db = tmp_path / "control-plane.db"
    graph_db = tmp_path / "graphs.db"
    monkeypatch.setenv("AGENT_BOM_DB", str(control_plane_db))
    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(graph_db))

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code == 0, result.output
    assert _fake_scan.environments[0]["AGENT_BOM_DB"] == str(control_plane_db)
    assert _fake_scan.environments[0]["AGENT_BOM_GRAPH_DB"] == str(graph_db)
    assert f"AGENT_BOM_GRAPH_DB={graph_db}" in result.output
    assert f"agent-bom serve --persist {control_plane_db}" in result.output


def test_quickstart_run_offline_succeeds_with_empty_vulnerability_db(tmp_path, monkeypatch):
    """The advertised offline first run must work before `agent-bom db update`."""
    sample_dir = tmp_path / "stack"
    graph_db = tmp_path / "graph.db"
    wrapper = tmp_path / "agent-bom"
    wrapper.write_text(f"#!{sys.executable}\nfrom agent_bom.cli import main\nmain()\n")
    wrapper.chmod(0o755)

    monkeypatch.setattr("agent_bom.cli._quickstart._resolve_agent_bom", lambda: str(wrapper))
    monkeypatch.setenv("AGENT_BOM_CONFIG", str(tmp_path / "no-profile.toml"))
    monkeypatch.setenv("AGENT_BOM_DB", str(tmp_path / "control.db"))
    monkeypatch.setenv("AGENT_BOM_DB_PATH", str(tmp_path / "empty-vulns.db"))
    monkeypatch.setenv("AGENT_BOM_GRAPH_DB", str(graph_db))
    monkeypatch.setenv("AGENT_BOM_LOCAL_ANALYTICS_DB", str(tmp_path / "analytics.db"))

    result = CliRunner().invoke(
        main,
        ["quickstart", "--run", "--offline", "--force", "--sample-dir", str(sample_dir)],
    )

    assert result.exit_code == 0, result.output
    report = expand_report(json.loads((sample_dir / "agent-bom-report.json").read_text()))
    assert report["scan_run"]["outcome"] == "complete"
    # The only issue is the non-coverage receipt that quickstart skips the vulnerability lane.
    assert [issue["code"] for issue in report["scan_run"]["issues"]] == ["vulnerability_scan_skipped"]
    assert not any(issue["affects_coverage"] for issue in report["scan_run"]["issues"])
    assert report["coverage_warnings"] == []
    assert report["summary"]["total_agents"] > 0
    assert report["summary"]["total_packages"] > 0
    assert report["summary"]["total_vulnerabilities"] == 0
    assert (sample_dir / "gateway-baseline-policy.json").is_file()

    def _server_packages(agents: list[dict]) -> dict[tuple[str, str], set[tuple[str, str]]]:
        return {
            (agent["name"], server["name"]): {(pkg["name"], pkg["version"]) for pkg in server.get("packages", [])}
            for agent in agents
            for server in agent.get("mcp_servers", [])
        }

    declared = _server_packages(json.loads((sample_dir / "inventory.json").read_text())["agents"])
    reported = _server_packages(report["agents"])
    missing = {key: pkgs - reported.get(key, set()) for key, pkgs in declared.items() if pkgs - reported.get(key, set())}
    assert missing == {}, "Every inventory-declared package must stay on its server after correlation"

    with sqlite3.connect(graph_db) as connection:
        assert connection.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0] > 0
        assert connection.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0] > 0
    from agent_bom.api.finding_collection import collect_scan_findings
    from agent_bom.api.store import SQLiteJobStore
    from agent_bom.cli._tenant import resolve_cli_tenant_id

    job = SQLiteJobStore(str(tmp_path / "control.db")).get(report["scan_id"], tenant_id=resolve_cli_tenant_id())
    assert job is not None, "Quickstart must persist the completed scan behind Overview and Findings"
    assert job.status.value == "done"
    assert {row["id"] for row in collect_scan_findings(job)} == {row["id"] for row in report["findings"]}


@pytest.mark.parametrize("case", ["same_second", "earlier_second", "wrong_scan", "wrong_tenant", "no_nodes", "no_edges", "incomplete"])
def test_quickstart_receipt_respects_timestamp_precision_and_identity(tmp_path, monkeypatch, case):
    from agent_bom.cli._quickstart import _verify_persisted_graph
    from agent_bom.db.graph_store import open_graph_db, save_graph
    from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedGraph, UnifiedNode

    monkeypatch.setenv("AGENT_BOM_TENANT_ID", "quickstart-test")
    started = datetime.now(timezone.utc).replace(microsecond=500_000)
    created = started - timedelta(seconds=1) if case == "earlier_second" else started
    graph = UnifiedGraph(
        scan_id="fresh-scan",
        tenant_id="other-tenant" if case == "wrong_tenant" else "quickstart-test",
        created_at=created.isoformat(timespec="seconds"),
    )
    if case != "no_nodes":
        graph.add_node(UnifiedNode(id="agent:a", entity_type=EntityType.AGENT, label="agent"))
        graph.add_node(UnifiedNode(id="server:s", entity_type=EntityType.SERVER, label="server"))
        if case != "no_edges":
            graph.add_edge(UnifiedEdge(source="agent:a", target="server:s", relationship=RelationshipType.USES))
    graph_db = tmp_path / "graph.db"
    with open_graph_db(graph_db) as connection:
        save_graph(connection, graph)
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(
            {
                "scan_id": "different-scan" if case == "wrong_scan" else graph.scan_id,
                "scan_run": {"outcome": "partial" if case == "incomplete" else "complete"},
            }
        )
    )

    if case == "same_second":
        receipt = _verify_persisted_graph(report_path=report_path, graph_db=graph_db, scan_started_at=started)
        assert receipt == {"scan_id": "fresh-scan", "nodes": 2, "edges": 1}
    else:
        with pytest.raises(ClickException, match="Persisted graph could not be verified"):
            _verify_persisted_graph(report_path=report_path, graph_db=graph_db, scan_started_at=started)


def test_quickstart_run_no_gateway_policy_skips_file(tmp_path, _fake_scan):
    sample_dir = tmp_path / "stack"

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--no-gateway-policy", "--sample-dir", str(sample_dir)])

    assert result.exit_code == 0, result.output
    assert not (sample_dir / "gateway-baseline-policy.json").exists()
    assert "Skipped gateway baseline policy" in result.output


def test_quickstart_run_treats_a_critical_verdict_as_completed_evidence(tmp_path, monkeypatch):
    sample_dir = tmp_path / "stack"
    calls: list[list[str]] = []

    def fake_run(args, check=False, **kwargs):  # noqa: ANN001, ANN003
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0 if "--exit-zero" in args else 1)

    monkeypatch.setattr("agent_bom.cli._quickstart._resolve_agent_bom", lambda: "agent-bom")
    monkeypatch.setattr("agent_bom.cli._quickstart.subprocess.run", fake_run)
    monkeypatch.setattr(
        "agent_bom.cli._quickstart._verify_persisted_graph",
        lambda **kwargs: {"scan_id": "fake-scan-id", "nodes": 3, "edges": 2},
    )

    monkeypatch.setattr("agent_bom.cli._quickstart._persist_completed_scan", lambda *args: None)

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert "--exit-zero" in calls[0]
    assert (sample_dir / "gateway-baseline-policy.json").is_file()
    assert "Onboarding complete" in result.output


def test_quickstart_run_surfaces_scan_failure(tmp_path, monkeypatch):
    sample_dir = tmp_path / "stack"
    monkeypatch.setattr("agent_bom.cli._quickstart._resolve_agent_bom", lambda: "agent-bom")
    monkeypatch.setattr(
        "agent_bom.cli._quickstart.subprocess.run",
        lambda args, check=False, **kwargs: subprocess.CompletedProcess(args, 2),
    )

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code != 0
    assert "Scan exited with status 2" in result.output


def test_quickstart_run_rejects_a_success_exit_without_persisted_graph(tmp_path, monkeypatch):
    sample_dir = tmp_path / "stack"
    graph_db = tmp_path / "missing-graph.db"
    monkeypatch.setenv("AGENT_BOM_DB", str(graph_db))
    monkeypatch.setattr("agent_bom.cli._quickstart._resolve_agent_bom", lambda: "agent-bom")
    monkeypatch.setattr(
        "agent_bom.cli._quickstart.subprocess.run",
        lambda args, check=False, **kwargs: subprocess.CompletedProcess(args, 0),
    )

    result = CliRunner().invoke(main, ["quickstart", "--run", "--offline", "--sample-dir", str(sample_dir)])

    assert result.exit_code != 0
    assert "persisted graph could not be verified" in result.output.lower()
    assert "Onboarding complete" not in result.output


def test_all_extra_composes_first_run_extras_without_mlflow():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    extras = pyproject["project"]["optional-dependencies"]

    all_extra = extras["all"]
    assert "agent-bom[ui]" in all_extra
    assert "agent-bom[mcp-server]" in all_extra
    assert "agent-bom[graph]" in all_extra
    assert "agent-bom[cloud]" in all_extra
    assert "agent-bom[dev]" not in all_extra
    assert "agent-bom[docs]" not in all_extra
    assert not any("mlflow" in dep.lower() for dep in all_extra)
    assert not any("mlflow" in dep.lower() for dep in extras["cloud"])


def test_completed_quickstart_readback_is_idempotent_and_preserves_conflicts(tmp_path, monkeypatch):
    from agent_bom.api.store import SQLiteJobStore
    from agent_bom.cli._quickstart import _persist_completed_scan

    monkeypatch.setenv("AGENT_BOM_TENANT_ID", "quickstart-a")
    report_path = tmp_path / "report.json"
    database = tmp_path / "control.db"
    payload = {"scan_id": "scan-a", "scan_run": {"outcome": "complete"}, "findings": []}
    report_path.write_text(json.dumps(payload))
    started = datetime.now(timezone.utc)
    _persist_completed_scan(report_path, database, "scan-a", started)
    _persist_completed_scan(report_path, database, "scan-a", started)
    store = SQLiteJobStore(str(database))
    assert store.get("scan-a", tenant_id="quickstart-a").result == payload
    assert store.get("scan-a", tenant_id="quickstart-b") is None
    report_path.write_text(json.dumps({**payload, "different": True}))
    retained_report = report_path.read_bytes()
    with pytest.raises(click.ClickException, match="JSON report and graph are retained"):
        _persist_completed_scan(report_path, database, "scan-a", started)
    assert report_path.read_bytes() == retained_report
    assert store.get("scan-a", tenant_id="quickstart-a").result == payload
