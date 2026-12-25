"""Parse package checks before any registry lookup."""

from __future__ import annotations

import re
from collections.abc import Callable

from mcp.server.mcpserver.exceptions import ToolError

from agent_bom.mcp_errors import CODE_VALIDATION_MISSING_REQUIRED, mcp_error_json
from agent_bom.security import sanitize_error


def normalize_check_package_spec(package: str, version: str | None = None) -> tuple[str, str]:
    """Parse MCP/CLI check input into ``(name, version)``.

    Accepts embedded ``name@version``, pip specifiers (``name==1.0``), and an
    optional separate ``version`` argument for agent discoverability.
    """
    spec = package.strip()
    if "@" not in spec:
        _specifier = re.split(r"(===|==|~=|!=|>=|<=|>|<)", spec, maxsplit=1)
        if len(_specifier) == 3:
            spec = f"{_specifier[0].strip()}@{_specifier[2].strip()}"
    if "@" in spec and not spec.startswith("@"):
        name, parsed_version = spec.rsplit("@", 1)
    elif spec.startswith("@") and spec.count("@") > 1:
        last_at = spec.rindex("@")
        name, parsed_version = spec[:last_at], spec[last_at + 1 :]
    else:
        name, parsed_version = spec, "latest"

    explicit_version = (version or "").strip()
    if explicit_version:
        if parsed_version not in ("latest", "") and parsed_version != explicit_version:
            raise ToolError(
                f"Conflicting versions for {name!r}: package embeds {parsed_version!r} "
                f"but version argument is {explicit_version!r}. Use one source."
            )
        parsed_version = explicit_version
    return name, parsed_version


def check_ecosystem(name: str, ecosystem: str, validate: Callable[[str], str]) -> str | None:
    """Only a scoped npm package supplies an unambiguous registry here."""
    ecosystem = ecosystem.strip()
    if not ecosystem:
        scope, _, package = name.partition("/")
        if not scope.startswith("@") or len(scope) == 1 or not package:
            return None
        if "/" in package or name.count("@") != 1 or any(char.isspace() for char in name):
            return None
        ecosystem = "npm"
    try:
        return validate(ecosystem)
    except ValueError as exc:
        raise ToolError(sanitize_error(exc)) from exc


def missing_check_ecosystem() -> str:
    return mcp_error_json(
        CODE_VALIDATION_MISSING_REQUIRED,
        "Specify ecosystem, for example pypi or npm. No registry was queried.",
        details={"argument": "ecosystem"},
    )
