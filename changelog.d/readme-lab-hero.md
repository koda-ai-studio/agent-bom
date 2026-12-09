### Changed

- The README graph is now the reference evidence lab drawn by the agent path view: Internet, public service, container, agent, its service account and the customer records it is granted, with the MCP server and the image CVE branching off. The lab records the agent as `hosted_on` its container, the canonical hosting relationship.

### Fixed

- Attack paths that step from a compute host to the workload it hosts now resolve that hop to the workload's recorded `hosted_on` edge, so their hop receipts are complete instead of `incomplete_hop_evidence`.
- The agent path view enters through an internet-facing endpoint in front of the agent's host, ends at the data the agent's own identity can open, places each branch one column past its deepest parent, and draws one finding occurrence once.
- `rollup=summary` opens the scope summary at any estate size; `rollup=1` is unchanged.
