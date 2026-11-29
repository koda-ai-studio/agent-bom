"""The client asks for the compact queue page on request and ships the expander SDK users need."""

from __future__ import annotations

import json
import subprocess
import sys

import httpx

from agent_bom.client import AgentBomClient, expand_compact_attack_path_page


def test_attack_paths_passes_view_and_expander_rebuilds_the_page():
    seen: list[httpx.Request] = []
    compact = {
        "view": "compact",
        "interned": {"entities": [], "hop_evidence": [{"relationship": "uses"}], "relationships": [], "objects": [], "edge_derived": []},
        "attack_paths": [{"hops": ["a", "b"], "hop_evidence_refs": [0], "object_refs": {}}],
        "edges": [],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=compact)

    client = AgentBomClient(base_url="http://agent-bom.test", transport=httpx.MockTransport(handler))
    page = client.attack_paths(scan_id="s1", limit=5, view="compact")
    assert dict(seen[0].url.params) == {"scan_id": "s1", "limit": "5", "view": "compact"}
    assert expand_compact_attack_path_page(page)["attack_paths"] == [{"hops": ["a", "b"], "hop_evidence": [{"relationship": "uses"}]}]

    client.attack_paths(scan_id="s1")
    assert "view" not in seen[1].url.params


def test_expander_imports_without_the_api_server():
    code = (
        "import sys, json; from agent_bom.client import expand_compact_attack_path_page; "
        "print(json.dumps(sorted(m for m in ('fastapi', 'starlette', 'agent_bom.api') if m in sys.modules)))"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == []
