"""Who hands work to whom in CrewAI crews, AutoGen chats and teams, and OpenAI Agents SDK handoffs."""

from __future__ import annotations

from pathlib import Path

from agent_bom.ai_components.framework_agents import scan_framework_agents
from agent_bom.graph.harness_model import flow_kind


def _scan(tmp_path: Path, source: str) -> dict[str, dict]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    return {agent["name"]: agent for agent in (item.to_dict() for item in scan_framework_agents(tmp_path))}


def _delegations(agent: dict) -> set[str]:
    return {edge["target_name"] for edge in agent["topology_edges"] if edge["relationship"] == "delegated_to"}


def _flows(agent: dict) -> dict[str, str]:
    return {
        edge["target_name"]: flow_kind(edge["relationship"], edge["evidence"], edge["kind"], [edge["branch"]] if edge["branch"] else [])
        for edge in agent["topology_edges"]
        if edge["relationship"] == "delegated_to"
    }


def _reasons(agent: dict) -> list[str]:
    return [route["reason"] for route in agent["unresolved_routes"]]


# ── CrewAI ───────────────────────────────────────────────────────────────────

_CREW = """
from crewai import Agent, Crew, Process, Task

manager = Agent(role="Manager", goal="g", backstory="b")
researcher = Agent(role="Researcher", goal="g", backstory="b", allow_delegation=True)
writer = Agent(role="Writer", goal="g", backstory="b")
research = Task(description="Research the topic", expected_output="notes", agent=researcher)
draft = Task(description="Write the draft", expected_output="draft", agent=writer, context=[research])
crew = Crew(agents=[researcher, writer], tasks=[research, draft], process={process}{manager})
"""


def test_hierarchical_crew_manager_delegates_to_every_member(tmp_path):
    agents = _scan(tmp_path, _CREW.format(process="Process.hierarchical", manager=", manager_agent=manager"))

    assert _delegations(agents["crew"]) == {"Manager", "Researcher", "Writer"}
    assert _flows(agents["crew"]) == {"Manager": "member", "Researcher": "member", "Writer": "member"}
    assert _delegations(agents["Manager"]) == {"Researcher", "Writer"}
    assert set(_flows(agents["Manager"]).values()) == {"handoff"}
    evidence = {
        edge["target_name"]: edge["evidence"] for edge in agents["crew"]["topology_edges"] if edge["relationship"] == "delegated_to"
    }
    assert "process=hierarchical" in evidence["Researcher"]
    assert "tasks: research" in evidence["Researcher"]
    assert "tasks: draft" in evidence["Writer"]


def test_allow_delegation_lets_an_agent_hand_work_to_its_crew_coworkers(tmp_path):
    agents = _scan(tmp_path, _CREW.format(process="Process.sequential", manager=""))

    assert _delegations(agents["Researcher"]) == {"Writer"}
    assert _flows(agents["Researcher"]) == {"Writer": "handoff"}
    # allow_delegation defaults to False in CrewAI.
    assert _delegations(agents["Writer"]) == set()
    assert "process=sequential" in agents["crew"]["topology_edges"][0]["evidence"]


def test_hierarchical_crew_with_manager_llm_names_the_created_manager(tmp_path):
    agents = _scan(tmp_path, _CREW.format(process="Process.hierarchical", manager=", manager_llm='gpt-4o'"))

    assert _delegations(agents["crew"]) == {"Researcher", "Writer"}
    assert all("manager_llm" in edge["evidence"] for edge in agents["crew"]["topology_edges"] if edge["relationship"] == "delegated_to")
    assert _reasons(agents["crew"]) == []


def test_unresolvable_crew_parts_are_labelled_not_dropped(tmp_path):
    source = (
        "from crewai import Agent, Crew\n"
        "lead = Agent(role='Lead', goal='g', backstory='b', allow_delegation=settings.delegate)\n"
        "crew = Crew(agents=[lead, *more_agents()], tasks=load_tasks(), process=choose(), manager_agent=build_manager())\n"
    )
    agents = _scan(tmp_path, source)

    assert _delegations(agents["crew"]) == {"Lead"}
    reasons = " ".join(_reasons(agents["crew"]))
    assert "member" in reasons and "tasks" in reasons and "process" in reasons and "manager" in reasons
    assert "allow_delegation" in " ".join(_reasons(agents["Lead"]))
    assert agents["crew"]["dynamic_edges"] is True


# ── AutoGen 0.2 group chats ──────────────────────────────────────────────────

_CHAT = """
from autogen import AssistantAgent, GroupChat, GroupChatManager, UserProxyAgent

planner = AssistantAgent("planner")
coder = AssistantAgent("coder")
reviewer = AssistantAgent("reviewer")
chat = GroupChat(agents=[planner, coder, reviewer], messages=[], {selection})
manager = GroupChatManager(groupchat=chat)
"""


def test_group_chat_round_robin_order_and_manager(tmp_path):
    agents = _scan(tmp_path, _CHAT.format(selection="speaker_selection_method='round_robin'"))

    assert _delegations(agents["chat"]) == {"planner", "coder", "reviewer"}
    assert _flows(agents["chat"]) == {"planner": "member", "coder": "member", "reviewer": "member"}
    assert "speaker_selection=round_robin" in agents["chat"]["topology_edges"][0]["evidence"]
    assert _delegations(agents["planner"]) == {"coder"}
    assert _delegations(agents["coder"]) == {"reviewer"}
    assert _delegations(agents["reviewer"]) == {"planner"}
    assert _delegations(agents["manager"]) == {"chat"}
    assert _flows(agents["manager"]) == {"chat": "member"}


def test_group_chat_allowed_and_disallowed_speaker_transitions(tmp_path):
    allowed = _scan(
        tmp_path,
        _CHAT.format(
            selection="allowed_or_disallowed_speaker_transitions={planner: [coder], coder: [reviewer, planner]}, "
            "speaker_transitions_type='allowed'"
        ),
    )
    assert _delegations(allowed["planner"]) == {"coder"}
    assert _delegations(allowed["coder"]) == {"reviewer", "planner"}
    assert _delegations(allowed["reviewer"]) == set()
    assert _flows(allowed["coder"]) == {"reviewer": "handoff", "planner": "handoff"}

    disallowed = _scan(
        tmp_path,
        _CHAT.format(selection="allowed_or_disallowed_speaker_transitions={planner: [reviewer]}, speaker_transitions_type='disallowed'"),
    )
    assert _delegations(disallowed["planner"]) == {"coder"}


def test_group_chat_function_selection_and_dynamic_members_are_labelled(tmp_path):
    agents = _scan(tmp_path, _CHAT.format(selection="speaker_selection_method=pick_next").replace("reviewer]", "*extra]"))

    assert _delegations(agents["chat"]) == {"planner", "coder"}
    reasons = " ".join(_reasons(agents["chat"]))
    assert "speaker selection" in reasons
    assert "member" in reasons


def test_nested_chats_delegate_to_their_recipients(tmp_path):
    source = (
        "from autogen import AssistantAgent\n"
        "writer = AssistantAgent('writer')\n"
        "critic = AssistantAgent('critic')\n"
        "writer.register_nested_chats([{'recipient': critic, 'max_turns': 1}], trigger=writer)\n"
        "writer.register_nested_chats(build_queue(), trigger=writer)\n"
    )
    agents = _scan(tmp_path, source)

    assert _delegations(agents["writer"]) == {"critic"}
    assert _flows(agents["writer"]) == {"critic": "member"}
    assert "nested chat" in " ".join(_reasons(agents["writer"]))


# ── AutoGen AgentChat 0.4 teams ─────────────────────────────────────────────


def test_round_robin_team_and_swarm_handoffs(tmp_path):
    source = (
        "from autogen_agentchat.agents import AssistantAgent\n"
        "from autogen_agentchat.base import Handoff\n"
        "from autogen_agentchat.teams import RoundRobinGroupChat, Swarm\n"
        "triage = AssistantAgent('triage', model_client=client, handoffs=['refunds', Handoff(target='billing'), 'nobody'])\n"
        "refunds = AssistantAgent('refunds', model_client=client)\n"
        "billing = AssistantAgent('billing', model_client=client, handoffs=[target_name])\n"
        "desk = Swarm([triage, refunds, billing])\n"
        "pair = RoundRobinGroupChat(participants=[refunds, billing])\n"
    )
    agents = _scan(tmp_path, source)

    assert _delegations(agents["desk"]) == {"triage", "refunds", "billing"}
    assert _flows(agents["desk"]) == {"triage": "member", "refunds": "member", "billing": "member"}
    assert _delegations(agents["triage"]) == {"refunds", "billing"}
    assert _flows(agents["triage"]) == {"refunds": "handoff", "billing": "handoff"}
    assert "nobody" in " ".join(route["evidence"] for route in agents["triage"]["unresolved_routes"])
    assert _reasons(agents["billing"])
    assert _delegations(agents["pair"]) == {"refunds", "billing"}
    assert "billing" in _delegations(agents["refunds"])


def test_selector_team_with_selector_func_is_labelled(tmp_path):
    source = (
        "from autogen_agentchat.agents import AssistantAgent\n"
        "from autogen_agentchat.teams import SelectorGroupChat\n"
        "a = AssistantAgent('a', model_client=client)\n"
        "b = AssistantAgent('b', model_client=client)\n"
        "team = SelectorGroupChat([a, b], model_client=client, selector_func=pick)\n"
    )
    agents = _scan(tmp_path, source)

    assert agents["team"]["framework"] == "autogen"
    assert _delegations(agents["team"]) == {"a", "b"}
    assert "speaker selection" in " ".join(_reasons(agents["team"]))


# ── OpenAI Agents SDK ────────────────────────────────────────────────────────


def test_agents_sdk_handoffs_and_agents_as_tools(tmp_path):
    source = (
        "from agents import Agent, handoff\n"
        "billing = Agent(name='Billing agent', instructions='i')\n"
        "refunds = Agent(name='Refund agent', instructions='i')\n"
        "translator = Agent(name='Translator', instructions='i')\n"
        "triage = Agent(\n"
        "    name='Triage agent',\n"
        "    handoffs=[billing, handoff(refunds, tool_name_override='refund'), handoff(agent=billing), pick_agent()],\n"
        "    tools=[translator.as_tool(tool_name='translate', tool_description='d')],\n"
        ")\n"
    )
    agents = _scan(tmp_path, source)

    triage = agents["Triage agent"]
    assert triage["framework"] == "openai-agents"
    assert _delegations(triage) == {"Billing agent", "Refund agent", "Translator"}
    assert _flows(triage) == {"Billing agent": "handoff", "Refund agent": "handoff", "Translator": "member"}
    assert "handoff" in " ".join(_reasons(triage))
    assert triage["dynamic_edges"] is True


def test_agents_sdk_handoffs_computed_at_run_time_are_labelled(tmp_path):
    agents = _scan(tmp_path, "from agents import Agent\ntriage = Agent(name='Triage', handoffs=build_handoffs())\n")

    assert _delegations(agents["Triage"]) == set()
    assert "handoffs" in " ".join(_reasons(agents["Triage"]))
