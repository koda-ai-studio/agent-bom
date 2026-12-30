"""Relative launch paths belong to the scanned project, never the caller's directory."""

import json

import pytest

from agent_bom.discovery import discover_project_configs
from agent_bom.discovery.dynamic import _detect_json_mcp
from agent_bom.models import MCPServer
from agent_bom.parsers import extract_packages, find_server_directory

_SERVER = {"command": "node", "args": ["services/helper/server.js"], "env": {"SESSION_TOKEN": "${SESSION_TOKEN}"}}
_CONFIG = {"mcpServers": {"helper": _SERVER}}


def _service(root, package, version):
    service = root / "services" / "helper"
    service.mkdir(parents=True)
    (service / "server.js").write_text("")
    (service / "package.json").write_text(json.dumps({"name": "svc", "version": "1.0.0", "dependencies": {package: version}}))
    lock = {"name": "svc", "lockfileVersion": 3, "packages": {"": {"dependencies": {package: version}}}}
    lock["packages"][f"node_modules/{package}"] = {"version": version}
    (service / "package-lock.json").write_text(json.dumps(lock))
    return service


def _project(tmp_path, config=".cursor/mcp.json"):
    project = tmp_path / "project"
    service = _service(project, "axios", "0.21.1")
    path = project / config
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_CONFIG))
    return project, service


@pytest.fixture
def unrelated(tmp_path):
    other = tmp_path / "unrelated"
    _service(other, "minimist", "1.2.0")
    return other


@pytest.mark.parametrize("config", [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".junie/mcp/mcp.json"])
@pytest.mark.parametrize("cwd", ["inside", "outside", "same_layout"])
def test_packages_come_from_the_scanned_project(tmp_path, monkeypatch, unrelated, config, cwd):
    project, service = _project(tmp_path, config)
    monkeypatch.chdir({"inside": project, "outside": tmp_path, "same_layout": unrelated}[cwd])
    (server,) = [s for agent in discover_project_configs(str(project)) for s in agent.mcp_servers]
    assert find_server_directory(server) == service.resolve()
    assert [(p.name, p.version) for p in extract_packages(server)] == [("axios", "0.21.1")]


def test_relative_project_argument_resolves_once(tmp_path, monkeypatch):
    project, service = _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    (server,) = [s for agent in discover_project_configs("project") for s in agent.mcp_servers]
    monkeypatch.chdir("/")
    assert find_server_directory(server) == service.resolve()


@pytest.mark.parametrize("config", ["mcp.json", ".cursor/mcp.json"])
def test_dynamic_config_uses_its_own_project(tmp_path, monkeypatch, unrelated, config):
    project, service = _project(tmp_path, config)
    monkeypatch.chdir(unrelated)
    agent = _detect_json_mcp(project / config, _CONFIG)
    assert find_server_directory(agent.mcp_servers[0]) == service.resolve()


def test_unknown_launch_root_never_borrows_the_current_directory(monkeypatch, unrelated):
    monkeypatch.chdir(unrelated)
    args = ["services/helper/server.js"]
    assert find_server_directory(MCPServer(name="h", command="node", args=args)) is None
    assert find_server_directory(MCPServer(name="h", command="node", working_dir="services/helper")) is None


def test_absolute_paths_and_working_directory_still_resolve(tmp_path, monkeypatch):
    project, service = _project(tmp_path)
    monkeypatch.chdir("/")
    script = str(service / "server.js")
    assert find_server_directory(MCPServer(name="h", command="node", args=[script])) == service
    assert find_server_directory(MCPServer(name="h", command="node", working_dir=str(service))) == service
    relative = MCPServer(name="h", command="node", working_dir="services/helper", launch_root=str(project))
    assert find_server_directory(relative) == service


def test_launch_root_is_not_part_of_server_identity():
    base = {"name": "h", "command": "node", "args": ["server.js"]}
    assert MCPServer(**base, launch_root="/one").canonical_id == MCPServer(**base).canonical_id


def test_blank_argument_is_not_the_project_root(tmp_path):
    assert find_server_directory(MCPServer(name="h", command="node", args=[""], launch_root=str(tmp_path))) is None


def test_inventory_paths_use_the_inventory_location(tmp_path, monkeypatch, unrelated):
    from agent_bom.inventory import build_agents_from_inventory

    project, service = _project(tmp_path)
    source = project / "inventory.json"
    data = {"agents": [{"name": "a", "mcp_servers": [{"name": "h", "command": "node", "working_dir": "services/helper"}]}]}
    source.write_text(json.dumps(data))
    monkeypatch.chdir(unrelated)
    assert find_server_directory(build_agents_from_inventory(data, str(source))[0].mcp_servers[0]) == service.resolve()
    assert find_server_directory(build_agents_from_inventory(data, "-")[0].mcp_servers[0]) is None


def test_launch_root_stays_out_of_api_and_fleet_payloads(tmp_path):
    from agent_bom.api.routes.discovery import _serialize_agent
    from agent_bom.fleet.sync_client import build_fleet_sync_payload

    project, _ = _project(tmp_path)
    agents = discover_project_configs(str(project))
    assert agents[0].mcp_servers[0].launch_root
    for payload in (_serialize_agent(agents[0]), build_fleet_sync_payload(agents, source_id="s")["agents"][0]):
        assert payload["mcp_servers"]
        assert all("launch_root" not in server for server in payload["mcp_servers"])
