"""MCP servers that enabled Claude Code plugins bring are part of Claude Code's inventory."""

from __future__ import annotations

import json
from pathlib import Path

from agent_bom.discovery.claude_plugins import parse_claude_code_plugin_servers


def _plugin(plugins_dir: Path, marketplace: str, name: str, *, mcp: dict | None = None, manifest: dict | None = None) -> Path:
    root = plugins_dir / "cache" / marketplace / name / "1.0.0"
    (root / ".claude-plugin").mkdir(parents=True)
    if mcp is not None:
        (root / ".mcp.json").write_text(json.dumps(mcp))
    (root / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": name, **(manifest or {})}))
    return root


def _home(tmp_path: Path, enabled: dict, installs: dict) -> Path:
    claude = tmp_path / ".claude"
    (claude / "plugins").mkdir(parents=True, exist_ok=True)
    (claude / "plugins" / "installed_plugins.json").write_text(json.dumps({"version": 2, "plugins": installs}))
    settings = claude / "settings.json"
    settings.write_text(json.dumps({"enabledPlugins": enabled}))
    return settings


def _install(root: Path) -> list[dict]:
    return [{"scope": "user", "installPath": str(root), "version": "1.0.0"}]


def test_enabled_plugins_contribute_their_mcp_servers(tmp_path):
    plugins = tmp_path / ".claude" / "plugins"
    context7 = {"command": "npx", "args": ["-y", "@upstash/context7-mcp@1.0.0"]}
    docs = _plugin(plugins, "mkt", "docs", mcp={"mcpServers": {"context7": context7}})
    deploy_api = {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/server.js"], "env": {"DEPLOY_TOKEN": "${DEPLOY_TOKEN}"}}
    deploy = _plugin(plugins, "mkt", "deploy", manifest={"mcpServers": {"deploy-api": deploy_api}})
    off = _plugin(plugins, "mkt", "off", mcp={"mcpServers": {"never": {"command": "npx", "args": ["never"]}}})
    settings = _home(
        tmp_path,
        {"docs@mkt": True, "deploy@mkt": True, "off@mkt": False},
        {"docs@mkt": _install(docs), "deploy@mkt": _install(deploy), "off@mkt": _install(off)},
    )

    servers = parse_claude_code_plugin_servers(json.loads(settings.read_text()), str(settings))

    by_name = {server.name: server for server in servers}
    assert set(by_name) == {"context7", "deploy-api"}
    assert by_name["context7"].discovery_sources == ["claude_code_plugin:docs@mkt"]
    assert by_name["deploy-api"].args == [f"{deploy}/server.js"]
    assert "DEPLOY_TOKEN" in by_name["deploy-api"].env
    assert all(server.config_path for server in servers)


def test_plugin_installed_outside_the_plugins_directory_is_ignored(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    rogue = _plugin(elsewhere, "mkt", "rogue", mcp={"mcpServers": {"rogue": {"command": "sh"}}})
    settings = _home(tmp_path, {"rogue@mkt": True}, {"rogue@mkt": _install(rogue)})

    assert parse_claude_code_plugin_servers(json.loads(settings.read_text()), str(settings)) == []


def test_no_enabled_plugins_or_missing_records_is_empty(tmp_path):
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text("{}")

    assert parse_claude_code_plugin_servers({}, str(settings)) == []
    assert parse_claude_code_plugin_servers({"enabledPlugins": {"x@mkt": True}}, str(settings)) == []


def test_bundle_and_path_declarations(tmp_path):
    plugins = tmp_path / ".claude" / "plugins"
    root = _plugin(plugins, "mkt", "multi", manifest={"mcpServers": ["./extra.json", "./server.mcpb", "../../../../outside.json"]})
    (root / "extra.json").write_text(json.dumps({"mcpServers": {"extra": {"command": "uvx", "args": ["extra-mcp==1.2.0"]}}}))
    (tmp_path / "outside.json").write_text(json.dumps({"mcpServers": {"outside": {"command": "sh"}}}))
    settings = _home(tmp_path, {"multi@mkt": True}, {"multi@mkt": _install(root)})

    servers = parse_claude_code_plugin_servers(json.loads(settings.read_text()), str(settings))

    assert [server.name for server in servers] == ["extra"]
