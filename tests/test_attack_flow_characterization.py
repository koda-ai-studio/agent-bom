"""Pin graph output before splitting the builder, including order and layout.

Regenerate only for intentional output changes with
AGENT_BOM_UPDATE_OUTPUT_GOLDENS=1 pytest tests/test_attack_flow_characterization.py.
"""

import copy
import json
import os
from pathlib import Path

import pytest

from agent_bom.output.attack_flow import build_attack_flow
from tests.test_attack_flow import _make_agents, _make_blast_radius


@pytest.mark.parametrize("case", ["all", "duplicate", "scoped", "missing", "cve", "severity", "framework", "agent", "empty", "lateral"])
def test_attack_flow_characterization(case):
    records = _make_blast_radius()
    records[0]["package_version_provenance"] = {"version_source": "lockfile", "confidence": "exact"}
    records[0]["owasp_mcp_tags"] = ["MCP01"]
    records[0]["owasp_agentic_tags"] = ["ASI01"]
    records[0]["eu_ai_act_tags"] = ["article-9"]
    options = {}
    if case == "duplicate":
        records += copy.deepcopy(records)
    elif case == "scoped":
        records[0]["package"] = "@fixture/tools@1.0"
        records[1]["package"] = "unversioned"
    elif case == "missing":
        records = [{"reachable_tools": ["fallback"]}, {"severity": "unknown", "package_version_provenance": "invalid"}]
    elif case == "cve":
        options = {"cve": records[0]["vulnerability_id"]}
    elif case == "severity":
        options = {"severity": "HIGH"}
    elif case == "framework":
        options = {"framework": "MCP01"}
    elif case == "agent":
        options = {"agent_name": "cursor"}
    elif case == "empty":
        options = {"cve": "absent"}
    elif case == "lateral":
        options = {
            "context_graph_data": {
                "shared_servers": [{"name": "filesystem", "agents": ["claude-desktop", "extra"], "tools": ["read", "write"]}]
            }
        }
    before = copy.deepcopy(records)
    result = build_attack_flow(records, _make_agents(), **options)
    assert records == before
    path = Path(__file__).parent / "fixtures" / "attack_flow" / f"{case}.json"
    serialized = json.dumps(result, indent=2) + "\n"
    if os.environ.get("AGENT_BOM_UPDATE_OUTPUT_GOLDENS") == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(serialized)
    assert serialized == path.read_text()
