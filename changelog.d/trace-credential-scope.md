### Fixed

- Trace access now checks which agents configured a credential before joining paths through a shared server, in both directions. A server reference alone cannot establish which caller supplied the key.
- Layer counts reflect the current filters. A partial graph cannot connect loaded assets through missing nodes in the agent and finding filters. Shared neighborhoods are now traversed from multiple starting points in a single pass per filter.
