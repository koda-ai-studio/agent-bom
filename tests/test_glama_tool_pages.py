"""Current Glama tool pages must prove exact contracts, not just tool names."""

import json
import urllib.error
from types import SimpleNamespace

import pytest

from tests.test_surface_freshness import _load_script


def state(route, payload):
    table = []

    def encode(value):
        if value is None:
            return -5
        index = len(table)
        table.append(None)
        if isinstance(value, dict):
            table[index] = {f"_{encode(key)}": encode(item) for key, item in value.items()}
        elif isinstance(value, list):
            table[index] = [encode(item) for item in value]
        else:
            table[index] = value
        return index

    encode({"loaderData": {f"routes/_public/mcp/servers/~namespace/~slug/_pages/{route}/_route": payload}})
    return "<script>window.__reactRouterContext.streamController.enqueue(" + json.dumps(json.dumps(table)) + ");</script>"


def server(slug="agent-bom"):
    return {
        "namespace": {"slug": "koda-ai-studio"},
        "slug": slug,
        "descriptionMarkdown": "agent-bom v0.115.9 MCP server mode exposes 1 MCP tools",
    }


@pytest.mark.parametrize("failure", [None, "wrong_server", "wrong_tool", "missing_schema", "schema_mismatch", "unreachable"])
def test_current_tool_page_contract_is_verified(monkeypatch, tmp_path, capsys, failure):
    checker = _load_script("check_glama_listing.py")
    expected = [{"name": "scan", "inputSchema": {"type": "object", "additionalProperties": False}}]
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps(expected))
    summary = state("schema", {"mcpServer": server(), "schema": {"capabilities": {"tools": {}}}, "tools": [{"name": "scan"}]})
    tool = dict(expected[0])
    if failure == "wrong_tool":
        tool["name"] = "another"
    elif failure == "missing_schema":
        tool.pop("inputSchema")
    elif failure == "schema_mismatch":
        tool["inputSchema"] = {"type": "object"}
    detail = state("tools/~toolName", {"mcpServer": server("other" if failure == "wrong_server" else "agent-bom"), "mcpServerTool": tool})
    fetched = []

    def fetch(url, timeout):
        fetched.append(url)
        if url == checker.DEFAULT_URL:
            return "agent-bom v0.115.9 MCP server mode exposes 1 MCP tools"
        if url == checker.DEFAULT_SCHEMA_URL:
            return summary
        assert url == checker.DEFAULT_URL + "/tools/scan"
        if failure == "unreachable":
            raise urllib.error.URLError("fixture unavailable")
        return detail

    monkeypatch.setattr(checker, "_fetch", fetch)
    monkeypatch.setattr(checker, "_fetch_json", lambda *_args: {"tools": []})
    result = checker.main(["--expected", "0.115.9", "--expected-tool-count", "1", "--expected-tool-contract-file", str(contract), "--json"])
    payload = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert result == (0 if failure is None else 1), payload
    assert payload["status"] == ("fresh_degraded" if failure is None else "stale")
    assert payload["directory_api"]["status"] == "empty"
    if failure is None:
        assert payload["exact_input_schemas"] is True
        assert payload["exact_tool_set"] is True
    assert fetched.count(checker.DEFAULT_URL + "/tools/scan") <= 1


@pytest.mark.parametrize("names", [[".."], ["."], ["../other"], ["scan?redirect=x"], ["scan", "scan"], ["scan"] * 65, []])
def test_tool_summary_rejects_unsafe_or_unbounded_fetches(monkeypatch, names):
    checker = _load_script("check_glama_listing.py")
    page = state("schema", {"mcpServer": server(), "tools": [{"name": name} for name in names]})
    monkeypatch.setattr(checker, "_fetch", lambda *_args: pytest.fail("invalid inventory must not trigger a request"))
    with pytest.raises(ValueError):
        checker._read_tool_page_evidence(page, checker.DEFAULT_URL, 20)


def test_tool_page_fetches_share_a_total_time_budget(monkeypatch):
    checker = _load_script("check_glama_listing.py")
    page = state("schema", {"mcpServer": server(), "tools": [{"name": "scan"}]})
    ticks = iter([0, 21])
    monkeypatch.setattr(checker, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(checker, "_fetch", lambda *_args: pytest.fail("expired budget must not trigger a request"))
    with pytest.raises(ValueError, match="time budget"):
        checker._read_tool_page_evidence(page, checker.DEFAULT_URL, 20)
