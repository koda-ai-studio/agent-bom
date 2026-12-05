"""Per-occurrence reach builds only what its answer reads: tools of servers a finding links to."""

from __future__ import annotations

import copy

import pytest

from agent_bom import context_graph
from agent_bom.context_graph import build_context_graph
from agent_bom.effective_reach import occurrence_contexts, occurrence_contexts_for_report
from scripts.generate_graph_benchmark_estate import generate_estate


def _server(name: str, package: str, tools: list[str], *, url: str = "", creds: list[str] | None = None) -> dict:
    return {
        "name": name,
        "transport": "sse" if url else "stdio",
        "url": url,
        "credential_env_vars": creds or [],
        "packages": [{"name": package, "version": "1.0.0", "ecosystem": "npm"}],
        "tools": [{"name": tool, "description": f"{tool} things"} for tool in tools],
    }


SHARED = "https://mcp.example.test/files"
AGENTS = [
    {
        "name": "agent-a",
        "type": "claude-desktop",
        "mcp_servers": [
            _server("files", "left-pad", ["read_file", "exec_shell"], url=SHARED, creds=["GITHUB_TOKEN"]),
            _server("web", "safe-lib", ["fetch_url", "delete_record"]),
        ],
    },
    {"name": "agent-b", "type": "cursor", "mcp_servers": [_server("files", "left-pad", ["read_file", "exec_shell"], url=SHARED)]},
    {"name": "agent-c", "type": "cursor", "mcp_servers": [_server("notes", "other-lib", ["write_note", "run_query"])]},
]
BLAST = [
    {
        "finding_id": "f-1",
        "vulnerability_id": "CVE-2026-0001",
        "severity": "critical",
        "package": "left-pad",
        "package_name": "left-pad",
        "package_version": "1.0.0",
        "affected_agents": ["agent-a"],
        "affected_servers": ["files"],
    },
    {
        "canonical_id": "c-2",
        "vulnerability_id": "CVE-2026-0001",
        "severity": "critical",
        "package": "left-pad",
        "package_name": "left-pad",
        "package_version": "1.0.0",
        "affected_agents": ["agent-b"],
        "affected_servers": ["files"],
    },
]


def _full(agents: list[dict], blast: list[dict]) -> dict:
    return occurrence_contexts(build_context_graph(copy.deepcopy(agents), copy.deepcopy(blast)), blast)


def _as_set(reach: dict) -> set:
    return {(key, tuple(sorted((name, repr(value)) for name, value in context.items()))) for key, context in reach.items()}


def test_scoped_reach_matches_the_full_graph_on_in_and_out_of_scope_servers() -> None:
    expected = _full(AGENTS, BLAST)
    assert expected, "the fixture must produce reach rows"
    assert any("exec_shell" in context["reachable_tools"] for context in expected.values())
    assert _as_set(occurrence_contexts_for_report(copy.deepcopy(AGENTS), copy.deepcopy(BLAST))) == _as_set(expected)


@pytest.mark.parametrize(("agents", "seed", "rate"), [(89, 2147, 1.0), (300, 7, 0.08)])
def test_scoped_reach_matches_the_full_graph_on_generated_estates(agents: int, seed: int, rate: float) -> None:
    report, _summary = generate_estate(agents=agents, seed=seed, vulnerable_package_rate=rate)
    blast = [{**row, "finding_id": f"finding-{index}"} for index, row in enumerate(report["blast_radius"])]
    expected = _full(report["agents"], blast)
    assert expected
    assert _as_set(occurrence_contexts_for_report(copy.deepcopy(report["agents"]), blast)) == _as_set(expected)


def test_scoped_reach_classifies_only_tools_of_linked_servers(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    classify = context_graph._classify_tool

    def counting(name: str, description: str = "", declared: object = None) -> list[str]:
        calls.append(name)
        return classify(name, description, declared)

    monkeypatch.setattr(context_graph, "_classify_tool", counting)
    occurrence_contexts_for_report(copy.deepcopy(AGENTS), copy.deepcopy(BLAST))
    # Only the two vulnerable "files" servers, and each distinct tool once.
    assert sorted(calls) == ["exec_shell", "read_file"]


def test_full_graph_still_classifies_every_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    classify = context_graph._classify_tool

    def counting(name: str, description: str = "", declared: object = None) -> list[str]:
        calls.append(name)
        return classify(name, description, declared)

    monkeypatch.setattr(context_graph, "_classify_tool", counting)
    graph = build_context_graph(copy.deepcopy(AGENTS), copy.deepcopy(BLAST))
    tools = {node.id for node in graph.nodes.values() if node.kind == context_graph.NodeKind.TOOL}
    assert len(tools) == 8
    assert "effective_reach" in graph.nodes["vuln:CVE-2026-0001"].metadata


def test_rows_without_an_identity_build_no_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    anonymous = [{key: value for key, value in row.items() if key not in {"finding_id", "canonical_id"}} for row in BLAST]
    assert _full(AGENTS, anonymous) == {}

    def no_build(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("no row can carry reach, so no graph is needed")

    monkeypatch.setattr("agent_bom.effective_reach.build_context_graph", no_build)
    assert occurrence_contexts_for_report(copy.deepcopy(AGENTS), anonymous) == {}
