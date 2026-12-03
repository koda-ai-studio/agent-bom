"""MCP servers contributed by enabled Claude Code plugins.

Claude Code records enabled plugins in ``enabledPlugins`` (``"<name>@<marketplace>": true``)
and each install's ``installPath`` in ``~/.claude/plugins/installed_plugins.json``.
A plugin declares servers in ``.mcp.json`` at its root, then in ``mcpServers`` of
``.claude-plugin/plugin.json``: an inline map, a path to a JSON config, or a list of
either. ``.mcpb`` and ``.dxt`` bundles are archives and are not read here.
https://code.claude.com/docs/en/plugins/manifest-reference

Only files under ``~/.claude/plugins`` are read, never through a symlink; a plugin
cache moved elsewhere with ``CLAUDE_CODE_PLUGIN_CACHE_DIR`` is not followed.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from agent_bom.discovery.config_parsers import parse_mcp_config
from agent_bom.discovery.platform_config import _read_json_config_no_symlink
from agent_bom.models import MCPServer

_logger = logging.getLogger(__name__)

_ROOT_VAR = "${CLAUDE_PLUGIN_ROOT}"
_MAX_PLUGINS = 200


def _within(path: Path, roots: list[Path]) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


def _read_json(path: Path, roots: list[Path]) -> dict | None:
    if not _within(path, roots) or not path.is_file():
        return None
    try:
        data = _read_json_config_no_symlink(path)
    except (OSError, ValueError) as exc:
        _logger.debug("Skipping Claude Code plugin file %s: %s", path.name, type(exc).__name__)
        return None
    return data if isinstance(data, dict) else None


def _install_paths(plugins_dir: Path, roots: list[Path]) -> dict[str, Path]:
    record = _read_json(plugins_dir / "installed_plugins.json", roots) or {}
    paths: dict[str, Path] = {}
    for plugin_id, installs in (record.get("plugins") or {}).items():
        entries = installs if isinstance(installs, list) else [installs]
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("installPath"), str):
                paths[str(plugin_id)] = Path(entry["installPath"]).expanduser()
                break
    return paths


def _substitute(value: Any, root: Path) -> Any:
    if isinstance(value, str):
        return value.replace(_ROOT_VAR, str(root))
    if isinstance(value, list):
        return [_substitute(item, root) for item in value]
    if isinstance(value, dict):
        return {key: _substitute(item, root) for key, item in value.items()}
    return value


def _declared_maps(root: Path, roots: list[Path]) -> list[tuple[dict, Path]]:
    """Every ``{name: server}`` map the plugin declares, with the file it came from."""
    found: list[tuple[dict, Path]] = []
    root_config = _read_json(root / ".mcp.json", roots)
    if root_config and isinstance(root_config.get("mcpServers"), dict):
        found.append((root_config["mcpServers"], root / ".mcp.json"))
    manifest_path = root / ".claude-plugin" / "plugin.json"
    manifest = _read_json(manifest_path, roots) or {}
    declared = manifest.get("mcpServers")
    for item in declared if isinstance(declared, list) else [declared]:
        if isinstance(item, dict):
            found.append((item, manifest_path))
        elif isinstance(item, str) and item.endswith(".json"):
            path = root / item
            config = _read_json(path, roots) if _within(path, [root.resolve()]) else None
            if config and isinstance(config.get("mcpServers"), dict):
                found.append((config["mcpServers"], path))
    return found


def parse_claude_code_plugin_servers(settings: dict, settings_path: str) -> list[MCPServer]:
    """Servers from the plugins a Claude Code settings file enables."""
    enabled = settings.get("enabledPlugins")
    if not isinstance(enabled, dict):
        return []
    plugin_ids = [str(plugin_id) for plugin_id, on in enabled.items() if on is True][:_MAX_PLUGINS]
    if not plugin_ids:
        return []
    plugins_dir = Path(settings_path).expanduser().parent / "plugins"
    roots = [plugins_dir.resolve()]
    installs = _install_paths(plugins_dir, roots)
    servers: list[MCPServer] = []
    for plugin_id in plugin_ids:
        root = installs.get(plugin_id)
        if root is None or not _within(root, roots):
            continue
        for server_map, source in _declared_maps(root, roots):
            parsed = parse_mcp_config({"mcpServers": _substitute(server_map, root)}, str(source))
            for server in parsed:
                server.discovery_sources = [f"claude_code_plugin:{plugin_id}"]
            servers.extend(parsed)
    return servers


__all__ = ["parse_claude_code_plugin_servers"]
