### Added
- Agent architecture now shows who hands work to whom in CrewAI, AutoGen and the OpenAI Agents SDK, read from source without running it (#5979, #5980):
  - CrewAI: each crew member's tasks and the crew's process type; a hierarchical crew's `manager_agent` delegates to every member, and `allow_delegation=True` lets an agent hand work to its coworkers.
  - AutoGen: `GroupChat` speaker selection, declared speaker transitions and round-robin order; `GroupChatManager`; nested chats; the `RoundRobinGroupChat`, `SelectorGroupChat`, `Swarm` and `MagenticOneGroupChat` teams; and `AssistantAgent(handoffs=[...])`.
  - OpenAI Agents SDK: `Agent(handoffs=[...])`, including `handoff(...)`, and agents used as tools with `as_tool()`.
- A member, task, manager, handoff or speaker rule the source computes at run time is listed as an unresolved route on its construct, never dropped. The architecture page labels the OpenAI Agents SDK by name.

### Changed
- `GET /v1/graph/agent-architecture` lists AutoGen and the OpenAI Agents SDK in `coverage.frameworks_modelled`, and `coverage.gaps` no longer lists the CrewAI manager, AutoGen speaker selection or Agents SDK handoffs.
