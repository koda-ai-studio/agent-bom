"""Per-build server bookkeeping for the context graph: endpoint sharing, package inventory and tool plans.

A full build adds every server's tools as it adds the server. A reach-only
build defers them: per-occurrence reach reads tools only of servers a
vulnerability links to, so the rest are never classified. Either way each
distinct tool is classified once per build; estates repeat a few tools across
thousands of servers, and a process-wide cache of fixed size thrashed on them.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable


class ServerIndex:
    """Configured-endpoint sharing, per-server package inventory and the build's tool plan."""

    def __init__(self, *, defer_tools: bool = False) -> None:
        self.server_to_agents: dict[str, list[str]] = defaultdict(list)
        self.shared_server_labels: dict[str, str] = {}
        self.server_inventory: dict[str, tuple[str, str, list]] = {}
        self._capabilities: dict[tuple[str, str, str], list[str]] = {}
        self._deferred: dict[str, tuple[dict, str]] | None = {} if defer_tools else None

    def defer_tools(self, srv_id: str, srv_dict: dict, agent_name: str) -> bool:
        """Hold a server's tools until vulnerabilities are linked; False when this build adds them now."""
        if self._deferred is None:
            return False
        self._deferred[srv_id] = (srv_dict, agent_name)
        return True

    def deferred_tools(self, server_ids: Iterable[str]) -> list[tuple[str, dict, str]]:
        """The held servers among ``server_ids``, in id order."""
        held = self._deferred or {}
        return [(srv_id, *held[srv_id]) for srv_id in sorted(set(server_ids)) if srv_id in held]

    def capabilities(self, classify: Callable[[str, str, object], list[str]], name: str, description: str, declared: object) -> list[str]:
        """``classify(name, description, declared)``, once per distinct tool in this build."""
        key = (str(name), str(description), repr(declared))
        if key not in self._capabilities:
            self._capabilities[key] = classify(name, description, declared)
        return list(self._capabilities[key])


__all__ = ["ServerIndex"]
