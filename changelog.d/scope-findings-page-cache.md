### Performance
- **Paging a scope's findings no longer rebuilds the scope on every page.** `GET /v1/graph/scope-findings` keeps each scope's disclosure in the bounded graph cache, keyed by tenant, scan, snapshot generation, scope, excluded scopes and finding-suppression revision, so a change to any of them is a fresh read. On a 400,000-node synthetic estate, later pages of a large account went from about 18 s each to 10 ms. The first read of a very large scope is still a full snapshot read.

### Fixed
- `GET /v1/graph/scope-findings` now refuses query parameters it does not declare (422) instead of ignoring them, as `/v1/intel/advisories/{id}/affected` already did.
- `/v1/affected` caps the agent and server names it lists at 200 each, and marks the reach `truncated` with the reason `names_limit` when it does.
