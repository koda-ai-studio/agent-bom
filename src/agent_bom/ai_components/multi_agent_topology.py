"""Who hands work to whom in multi-agent teams, read from source without running it.

- CrewAI ``Crew``: members with their tasks and process type; a hierarchical
  crew's ``manager_agent`` delegates to every member; ``allow_delegation=True``
  lets an agent hand work to its crew coworkers (CrewAI defaults it to False).
- AutoGen ``GroupChat``: members, speaker selection, declared speaker
  transitions and round-robin order; ``GroupChatManager`` runs its chat;
  ``register_nested_chats`` hands work to each recipient.
- AutoGen AgentChat teams (``RoundRobinGroupChat``, ``SelectorGroupChat``,
  ``Swarm``, ``MagenticOneGroupChat``) and ``AssistantAgent(handoffs=[...])``.
- OpenAI Agents SDK ``Agent(handoffs=[...])`` and ``agent.as_tool()``.

A member, task, manager, handoff or speaker rule the source computes at run
time is recorded as an unresolved route on its construct, never dropped.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

from agent_bom.ai_components.framework_models import FrameworkAgent, FrameworkTopologyEdge

_CREW = "Crew"
_GROUP_CHAT = "GroupChat"
_TEAMS = frozenset({"RoundRobinGroupChat", "SelectorGroupChat", "Swarm", "MagenticOneGroupChat"})
_SPEAKER_FUNCTIONS = ("selector_func", "candidate_func")
_HANDOFF_HELPERS = frozenset({"handoff", "Handoff"})
_LABEL_CHARS = 80


@dataclass
class MultiAgentTopology:
    edges: list[FrameworkTopologyEdge] = field(default_factory=list)
    unresolved_routes: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


def collect_multi_agent_topology(
    tree: ast.Module,
    rel_path: str,
    agent_by_binding: dict[str, FrameworkAgent],
    agent_by_line: dict[int, FrameworkAgent],
    lists: dict[str, ast.List | ast.Tuple],
    aliases: dict[str, str],
    agent_calls: frozenset[str],
) -> MultiAgentTopology:
    collector = _Collector(tree, rel_path, agent_by_binding, agent_by_line, lists, aliases, agent_calls)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            collector.visit_call(node)
    return collector.result


def _short(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


def _argument(call: ast.Call, name: str, position: int) -> ast.AST | None:
    value = _keyword(call, name)
    if value is None and len(call.args) > position and not isinstance(call.args[position], ast.Starred):
        return call.args[position]
    return value


def _literal(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _label(node: ast.AST) -> str:
    text = ast.unparse(node)
    return text if len(text) <= _LABEL_CHARS else text[: _LABEL_CHARS - 1] + "…"


class _Collector:
    def __init__(
        self,
        tree: ast.Module,
        rel_path: str,
        agent_by_binding: dict[str, FrameworkAgent],
        agent_by_line: dict[int, FrameworkAgent],
        lists: dict[str, ast.List | ast.Tuple],
        aliases: dict[str, str],
        agent_calls: frozenset[str],
    ) -> None:
        self.rel_path = rel_path
        self.agent_calls = agent_calls
        self.agent_by_binding = agent_by_binding
        self.agent_by_line = agent_by_line
        self.lists = lists
        self.aliases = aliases
        self.result = MultiAgentTopology()
        self.calls: dict[str, ast.Call] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.calls[target.id] = node.value
        self.by_name: dict[str, FrameworkAgent] = {}
        for binding, agent in agent_by_binding.items():
            call = self.calls.get(binding)
            names = [agent.name, binding]
            if call is not None:
                names += [_literal(_keyword(call, "name")), _literal(call.args[0]) if call.args else ""]
            for name in names:
                if name:
                    self.by_name.setdefault(name, agent)

    # ── recording ──

    def edge(self, source: FrameworkAgent, target: FrameworkAgent, line: int, evidence: str, confidence: str = "high") -> None:
        if source.stable_id == target.stable_id:
            return
        self.result.edges.append(
            FrameworkTopologyEdge(
                source_id=source.stable_id,
                source_name=source.name,
                target_id=target.stable_id,
                target_name=target.name,
                relationship="delegated_to",
                file_path=self.rel_path,
                line_number=line,
                framework=source.framework,
                evidence=evidence,
                confidence=confidence,
            )
        )

    def peers(self, members: list[FrameworkAgent], line: int, construct: str) -> None:
        for index, left in enumerate(members):
            for right in members[index + 1 :]:
                self.result.edges.append(
                    FrameworkTopologyEdge(
                        source_id=left.stable_id,
                        source_name=left.name,
                        target_id=right.stable_id,
                        target_name=right.name,
                        relationship="shares_server",
                        file_path=self.rel_path,
                        line_number=line,
                        framework=left.framework,
                        evidence=f"shared {construct} membership",
                        confidence="medium",
                    )
                )

    def unresolved(self, agent: FrameworkAgent, node: ast.AST, line: int, reason: str) -> None:
        self.result.unresolved_routes.setdefault(agent.stable_id, []).append(
            {"evidence": _label(node), "line_number": line, "reason": reason}
        )

    # ── resolution ──

    def agent_of(self, node: ast.AST) -> FrameworkAgent | None:
        if isinstance(node, ast.Name):
            return self.agent_by_binding.get(node.id)
        # An inline constructor is matched by its line, so only an agent constructor may match.
        if isinstance(node, ast.Call) and _short(node.func, self.aliases) in self.agent_calls:
            return self.agent_by_line.get(getattr(node, "lineno", 0))
        return None

    def items(self, node: ast.AST | None) -> list[ast.AST] | None:
        """The elements of a literal list, a list bound to a name, or None when the source computes it."""
        if isinstance(node, ast.Name) and node.id in self.lists:
            node = self.lists[node.id]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return list(node.elts)
        return None

    def members(self, owner: FrameworkAgent, node: ast.AST | None, line: int) -> list[FrameworkAgent]:
        if node is None:
            return []
        elements = self.items(node)
        if elements is None:
            self.unresolved(owner, node, line, "member list is computed at run time")
            return []
        members: list[FrameworkAgent] = []
        for element in elements:
            agent = self.agent_of(element)
            if agent is None:
                self.unresolved(owner, element, line, "member is not an agent declared in this file")
            elif agent not in members:
                members.append(agent)
        return members

    # ── constructs ──

    def visit_call(self, call: ast.Call) -> None:
        short = _short(call.func, self.aliases)
        line = getattr(call, "lineno", 1)
        if short == "register_nested_chats" and isinstance(call.func, ast.Attribute):
            self.nested_chats(call, line)
            return
        owner = self.agent_by_line.get(line)
        if owner is None:
            return
        if short == _CREW:
            self.crew(owner, call, line)
        elif short == _GROUP_CHAT:
            self.group_chat(owner, call, line)
        elif short in _TEAMS:
            self.team(owner, short, call, line)
        elif short == "GroupChatManager":
            chat = self.agent_of(_argument(call, "groupchat", 0) or ast.Constant(None))
            if chat is not None:
                self.edge(owner, chat, line, "GroupChatManager(groupchat=...) runs the chat")
        self.handoffs(owner, call, line)
        self.agents_as_tools(owner, call, line)

    def crew(self, crew: FrameworkAgent, call: ast.Call, line: int) -> None:
        members = self.members(crew, _keyword(call, "agents"), line)
        process = self.process(crew, call, line)
        tasks, task_agents = self.tasks(crew, call, line)
        manager_node = _keyword(call, "manager_agent")
        manager = self.agent_of(manager_node) if manager_node is not None else None
        detail = f"process={process}"
        if process == "hierarchical" and manager is None and _keyword(call, "manager_llm") is not None:
            detail += ", manager_llm: CrewAI creates the manager"
        for member in [*members, *(agent for agent in task_agents if agent not in members)]:
            assigned = tasks.get(member.stable_id, [])
            suffix = f"; tasks: {', '.join(assigned)}" if assigned else ""
            self.edge(crew, member, line, f"Crew(agents=[...], {detail}){suffix}")
        self.peers(members, line, "Crew")
        if manager_node is not None and manager is None:
            self.unresolved(crew, manager_node, line, "manager agent is built at run time")
        if process == "hierarchical" and manager_node is None and _keyword(call, "manager_llm") is None:
            self.unresolved(crew, call.func, line, "hierarchical crew names no manager_agent or manager_llm")
        if manager is not None:
            self.edge(crew, manager, line, f"Crew(manager_agent={manager.name}, {detail})")
            for member in members:
                self.edge(manager, member, line, "manager_agent delegates (process=hierarchical)")
        for member in members:
            self.allow_delegation(member, members, line)

    def process(self, crew: FrameworkAgent, call: ast.Call, line: int) -> str:
        node = _keyword(call, "process")
        if node is None:
            return "sequential"
        value = node.attr if isinstance(node, ast.Attribute) else _literal(node)
        if value in {"sequential", "hierarchical"}:
            return value
        self.unresolved(crew, node, line, "process type is chosen at run time")
        return "unknown"

    def tasks(self, crew: FrameworkAgent, call: ast.Call, line: int) -> tuple[dict[str, list[str]], list[FrameworkAgent]]:
        """Task names per assigned agent id, and those agents in task order."""
        node = _keyword(call, "tasks")
        if node is None:
            return {}, []
        elements = self.items(node)
        if elements is None:
            self.unresolved(crew, node, line, "tasks are computed at run time")
            return {}, []
        assigned: dict[str, list[str]] = {}
        agents: list[FrameworkAgent] = []
        for element in elements:
            task = self.calls.get(element.id) if isinstance(element, ast.Name) else element
            if not isinstance(task, ast.Call) or _short(task.func, self.aliases) != "Task":
                self.unresolved(crew, element, line, "task is not declared in this file")
                continue
            agent = self.agent_of(_keyword(task, "agent") or ast.Constant(None))
            if agent is not None:
                name = element.id if isinstance(element, ast.Name) else _literal(_keyword(task, "name")) or f"task@{task.lineno}"
                if agent.stable_id not in assigned:
                    agents.append(agent)
                assigned.setdefault(agent.stable_id, []).append(name)
        return assigned, agents

    def allow_delegation(self, agent: FrameworkAgent, coworkers: list[FrameworkAgent], line: int) -> None:
        call = next((self.calls[b] for b, a in self.agent_by_binding.items() if a is agent and b in self.calls), None)
        node = _keyword(call, "allow_delegation") if call is not None else None
        if node is None:
            return
        if not isinstance(node, ast.Constant):
            self.unresolved(agent, node, line, "allow_delegation is set at run time")
        elif node.value is True:
            for coworker in coworkers:
                self.edge(agent, coworker, line, "allow_delegation=True (crew coworkers)", "medium")

    def group_chat(self, chat: FrameworkAgent, call: ast.Call, line: int) -> None:
        members = self.members(chat, _argument(call, "agents", 0), line)
        method_node = _keyword(call, "speaker_selection_method")
        method = "auto" if method_node is None else _literal(method_node).lower()
        if method_node is not None and not method:
            method = "function"
            self.unresolved(chat, method_node, line, "speaker selection is a function; who speaks next is decided at run time")
        for member in members:
            self.edge(chat, member, line, f"GroupChat(agents=[...], speaker_selection={method})")
        self.peers(members, line, "GroupChat")
        if not self.transitions(chat, call, members, line) and method == "round_robin":
            self.round_robin(members, line, "round_robin speaker order")

    def transitions(self, chat: FrameworkAgent, call: ast.Call, members: list[FrameworkAgent], line: int) -> bool:
        node = _keyword(call, "allowed_or_disallowed_speaker_transitions")
        if node is None:
            return False
        kind = _literal(_keyword(call, "speaker_transitions_type"))
        if not isinstance(node, ast.Dict) or kind not in {"allowed", "disallowed"}:
            self.unresolved(chat, node, line, "speaker transitions are computed at run time")
            return True
        for key, value in zip(node.keys, node.values, strict=False):
            source = self.agent_of(key) if key is not None else None
            targets = self.items(value)
            if source is None or targets is None:
                self.unresolved(chat, value if source else (key or node), line, "speaker transition is not a literal agent list")
                continue
            named = [agent for agent in (self.agent_of(target) for target in targets) if agent is not None]
            allowed = named if kind == "allowed" else [member for member in members if member not in named]
            for target in allowed:
                self.edge(source, target, line, f"{kind} speaker transition")
        return True

    def round_robin(self, members: list[FrameworkAgent], line: int, evidence: str) -> None:
        if len(members) < 2:
            return
        for index, member in enumerate(members):
            self.edge(member, members[(index + 1) % len(members)], line, evidence)

    def team(self, team: FrameworkAgent, short: str, call: ast.Call, line: int) -> None:
        members = self.members(team, _argument(call, "participants", 0), line)
        selection = {"RoundRobinGroupChat": "round_robin", "Swarm": "handoffs", "MagenticOneGroupChat": "orchestrator"}.get(short, "model")
        for function in _SPEAKER_FUNCTIONS:
            node = _keyword(call, function)
            if node is not None and not (isinstance(node, ast.Constant) and node.value is None):
                selection = "function"
                self.unresolved(team, node, line, f"speaker selection uses {function}; who speaks next is decided at run time")
        for index, member in enumerate(members):
            first = ", initial speaker" if short == "Swarm" and index == 0 else ""
            self.edge(team, member, line, f"{short}(participants=[...], speaker_selection={selection}{first})")
        self.peers(members, line, short)
        if short == "RoundRobinGroupChat":
            self.round_robin(members, line, "round_robin speaker order")

    def nested_chats(self, call: ast.Call, line: int) -> None:
        func = call.func
        owner = self.agent_of(func.value) if isinstance(func, ast.Attribute) else None
        if owner is None:
            return
        queue = _argument(call, "chat_queue", 0)
        elements = self.items(queue)
        if elements is None:
            self.unresolved(owner, queue or call, line, "nested chat queue is computed at run time")
            return
        for element in elements:
            recipient = None
            if isinstance(element, ast.Dict):
                recipient_node = next((v for k, v in zip(element.keys, element.values, strict=False) if _literal(k) == "recipient"), None)
                recipient = self.agent_of(recipient_node) if recipient_node is not None else None
            if recipient is None:
                self.unresolved(owner, element, line, "nested chat recipient is not an agent declared in this file")
            else:
                self.edge(owner, recipient, line, "register_nested_chats(recipient=...)")

    def handoffs(self, owner: FrameworkAgent, call: ast.Call, line: int) -> None:
        node = _keyword(call, "handoffs")
        if node is None:
            return
        elements = self.items(node)
        if elements is None:
            self.unresolved(owner, node, line, "handoffs are computed at run time")
            return
        for element in elements:
            target = self.handoff_target(element)
            if target is None:
                self.unresolved(owner, element, line, "handoff target is not an agent declared in this file")
            else:
                self.edge(owner, target, line, "handoffs=[...]")

    def handoff_target(self, node: ast.AST) -> FrameworkAgent | None:
        if isinstance(node, ast.Constant):
            return self.by_name.get(_literal(node))
        if isinstance(node, ast.Call) and _short(node.func, self.aliases) in _HANDOFF_HELPERS:
            target = _argument(node, "agent", 0) or _keyword(node, "target")
            if isinstance(target, ast.Constant):
                return self.by_name.get(_literal(target))
            return self.agent_of(target) if target is not None else None
        return self.agent_of(node)

    def agents_as_tools(self, owner: FrameworkAgent, call: ast.Call, line: int) -> None:
        for element in self.items(_keyword(call, "tools")) or []:
            if isinstance(element, ast.Call) and isinstance(element.func, ast.Attribute) and element.func.attr == "as_tool":
                target = self.agent_of(element.func.value)
                if target is None:
                    self.unresolved(owner, element, line, "agent used as a tool is not declared in this file")
                else:
                    self.edge(owner, target, line, "as_tool() sub-agent")
