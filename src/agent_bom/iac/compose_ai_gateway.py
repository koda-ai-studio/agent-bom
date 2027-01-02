"""Docker Compose rule for AI gateways reachable from other hosts (COMPOSE-012).

These services hold provider keys and run prompts on them, so a reachable
console is both a credential store and a way to spend someone else's quota.
"""

from __future__ import annotations

import re
from typing import Any

from agent_bom.iac.models import IaCFinding
from agent_bom.iac.yaml_lines import item_line, key_line

_AI_GATEWAY_IMAGES = {
    "litellm": "LiteLLM",
    "litellm-database": "LiteLLM",
    "litellm-non_root": "LiteLLM",
    "open-webui": "Open WebUI",
    "one-api": "One API",
    "new-api": "New API",
    "langflow": "Langflow",
    "flowise": "Flowise",
    "ollama": "Ollama",
}
_ALL_INTERFACES = frozenset({"", "0.0.0.0", "::", "*"})  # nosec B104 - values to detect, not a bind
_DEFAULTED_VAR_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^${}]*)\}")
_FALSE_VALUES = frozenset({"false", "0", "no", "off"})


def _gateway(image: Any) -> str | None:
    repository = str(image or "").split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]
    return _AI_GATEWAY_IMAGES.get(repository.lower())


def _published_on_all_interfaces(port: Any) -> bool:
    """Whether a port entry binds every interface; an unresolved variable address is not a claim."""
    if isinstance(port, dict):
        host = _DEFAULTED_VAR_RE.sub(r"\1", str(port.get("host_ip") or ""))
        return port.get("target") is not None and host.strip("[]") in _ALL_INTERFACES
    if isinstance(port, bool) or not isinstance(port, (str, int)):
        return False
    fields = _DEFAULTED_VAR_RE.sub(r"\1", str(port)).rsplit(":", 2)
    if len(fields) < 3:
        return not any("$" in field for field in fields[:-1])
    return fields[0].strip("[]") in _ALL_INTERFACES


def _sign_in_disabled(product: str, environment: list[tuple[str, str, int]]) -> bool:
    return product == "Open WebUI" and any(
        name == "WEBUI_AUTH" and value.strip().strip("'\"").lower() in _FALSE_VALUES for name, value, _ in environment
    )


def ai_gateway_findings(name: str, service: dict[str, Any], rel_path: str, environment: list[tuple[str, str, int]]) -> list[IaCFinding]:
    """COMPOSE-012 for one service, at most one finding."""
    product = _gateway(service.get("image"))
    ports = service.get("ports")
    if product is None or not isinstance(ports, list):
        return []
    index = next((i for i, port in enumerate(ports) if _published_on_all_interfaces(port)), None)
    if index is None:
        return []
    open_access = _sign_in_disabled(product, environment)
    return [
        IaCFinding(
            rule_id="COMPOSE-012",
            severity="high" if open_access else "medium",
            title=f"{product} published on every host interface" + (" with sign-in disabled" if open_access else ""),
            message=(
                f"Service '{name}' publishes {product} on every host interface, so any host that can route to this one can reach it. "
                "Bind the port to 127.0.0.1 or put an authenticating proxy in front, and keep sign-in on."
            ),
            file_path=rel_path,
            line_number=item_line(ports, index, key_line(service, "ports")),
            category="compose",
            compliance=["CIS-Docker-5.13", "NIST-SC-7", "NIST-AC-3"],
        )
    ]
