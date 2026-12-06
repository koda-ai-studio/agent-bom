"""The Crypto lane filters reach every surface: CLI, Python client, MCP findings tool and report exports."""

from __future__ import annotations

import asyncio
import gzip
import json
from typing import Any

import pytest
from click.testing import CliRunner
from starlette.testclient import TestClient

from agent_bom.api.server import app
from agent_bom.cli import main
from agent_bom.client import AgentBomClient
from tests.api.test_findings_crypto_filters_api import crypto_and_cve_findings
from tests.api.test_scan_job_sla_history import job
from tests.api.test_scan_job_sla_history import scan_store as history_store  # noqa: F401
from tests.auth_helpers import proxy_headers
from tests.test_cli_findings import _install_fake_client


@pytest.fixture
def scan_store(history_store):  # noqa: F811 - imported parametrized fixture
    return history_store


def test_cli_findings_list_passes_lane_and_crypto_filters(monkeypatch) -> None:
    fake = _install_fake_client(monkeypatch)
    args = ["findings", "list", "--lane", "crypto", "--crypto-class", "weak-now", "--crypto-family", "rsa", "--format", "json"]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    sent = fake.calls[0][1]
    assert (sent["lane"], sent["crypto_class"], sent["crypto_family"]) == ("crypto", "weak-now", "rsa")


@pytest.mark.parametrize(("flag", "value"), [("--crypto-class", "pq-ready"), ("--crypto-family", "quantum"), ("--lane", "nope")])
def test_cli_rejects_unknown_crypto_values(monkeypatch, flag: str, value: str) -> None:
    _install_fake_client(monkeypatch)
    result = CliRunner().invoke(main, ["findings", "list", flag, value])
    assert result.exit_code == 2


def test_client_sends_lane_and_crypto_filters(monkeypatch) -> None:
    captured: dict[str, Any] = {}

    def fake_request(self: AgentBomClient, method: str, path: str, **kwargs: Any) -> dict:
        captured.update(method=method, path=path, params=kwargs.get("params"))
        return {}

    monkeypatch.setattr(AgentBomClient, "_request", fake_request)
    AgentBomClient(base_url="http://127.0.0.1:1").list_findings(lane="crypto", crypto_class="vulnerable-to-quantum", crypto_family="ecc")
    assert captured["path"] == "/v1/findings"
    assert captured["params"]["lane"] == "crypto"
    assert (captured["params"]["crypto_class"], captured["params"]["crypto_family"]) == ("vulnerable-to-quantum", "ecc")
    AgentBomClient(base_url="http://127.0.0.1:1").list_findings()
    assert "crypto_class" not in captured["params"] and "lane" not in captured["params"]


def test_mcp_findings_query_filters_the_crypto_lane(scan_store, monkeypatch) -> None:
    from agent_bom.mcp_tools.findings import findings_query_impl

    scan_store.put(job(9, findings=crypto_and_cve_findings()))
    monkeypatch.setenv("AGENT_BOM_MCP_TENANT_ID", "history-tenant")
    lane = json.loads(asyncio.run(findings_query_impl(lane="crypto", window_days=0)))
    assert lane["count"] == 4 and {row["lane"] for row in lane["findings"]} == {"crypto"}
    narrowed = json.loads(asyncio.run(findings_query_impl(crypto_class="weak-now", crypto_family="rsa", window_days=0)))
    assert narrowed["count"] == 1 and narrowed["filters"]["crypto_family"] == "rsa"
    refused = json.loads(asyncio.run(findings_query_impl(crypto_family="quantum")))
    assert refused["error"]["details"]["argument"] == "crypto_family"


def test_report_export_of_the_crypto_lane_carries_lane_and_family(scan_store, monkeypatch, tmp_path) -> None:
    from agent_bom.api.report_worker import _run_report_job_sync

    scan_store.put(job(9, findings=crypto_and_cve_findings()))
    monkeypatch.setenv("AGENT_BOM_REPORT_ARTIFACT_DIR", str(tmp_path))
    monkeypatch.setattr("agent_bom.api.routes.reports.submit_report_job", _run_report_job_sync)
    headers = proxy_headers(role="analyst", tenant="history-tenant")
    with TestClient(app) as client:
        created = client.post("/v1/reports", json={"lane": "crypto", "window_days": 0}, headers=headers)
        assert created.status_code == 202, created.text
        report = client.get(f"/v1/reports/{created.json()['job_id']}", headers=headers).json()
        assert report["status"] == "done", report
        exported = client.get(report["download_url"], headers={**headers, "X-Agent-Bom-Download-Token": report["download_token"]})
    rows = [json.loads(line) for line in gzip.decompress(exported.content).decode().splitlines()]
    assert len(rows) == 4 and {row["lane"] for row in rows} == {"crypto"}
    assert sorted(row["evidence"]["algorithm_family"] for row in rows) == ["ecc", "hash", "rsa", "rsa"]
