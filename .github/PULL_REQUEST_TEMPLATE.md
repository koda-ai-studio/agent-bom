## Summary
<!-- What does this PR do? Keep it to 1-3 bullet points. -->

## Related Issues
<!-- Closes #XXX (auto-closes on merge) -->

## Before requesting review

- [ ] Every commit shows **Verified** in the PR's Commits tab (cryptographic signature, `-S`).
- [ ] Every commit has a DCO `Signed-off-by` trailer matching its author or committer (`-s`).
- [ ] **Commit signatures and DCO** passed for the latest push.

Avoid GitHub's **Update branch** button. Its merge commit can lack DCO sign-off. Refresh locally with `scripts/refresh-pr-branch.sh your-branch` before requesting review.

Use `git commit -s -S` for both. See [Signing your commits](https://github.com/koda-ai-studio/agent-bom/blob/main/CONTRIBUTING.md#signing-your-commits) for setup and repair instructions.

## Test plan
<!-- How was this tested? -->

- [ ] `pytest tests/ -x -q` passes
- [ ] A test that failed before this change passes after it (paste the red and green runs above), or a maintainer applied `no-tests-needed`
- [ ] No new network destination, credential access, dependency or weakened check — or it is explained above (see `.agents/skills/secure-change`)
- [ ] If a coding agent helped, I reviewed every line it wrote
- [ ] `ruff check src/ && ruff format --check src/` passes
- [ ] TypeScript: `cd ui && npx tsc --noEmit` (if UI changes)
- [ ] Manual verification (describe below)
- [ ] Targeted end-to-end or contract coverage added/updated when shared wiring changed

## Breaking changes
- [ ] None
- [ ] Yes — describe migration path below

## Checklist
- [ ] Version bumped if this is a release PR (`scripts/bump-version.py`)
- [ ] `changelog.d/<slug>.md` fragment added (not a `CHANGELOG.md` edit) if this changes released behavior, user-facing docs, packaging, deployment, security posture, or compatibility
- [ ] Docs/diagrams updated if features changed (`ARCHITECTURE.md`, `README.md`, SVGs)
- [ ] No secrets, credentials, or personally identifiable data in diff
- [ ] Backend, CLI, UI, docs, schema, deploy config, and tests are aligned for this change
- [ ] Branch is refreshed against current `main` if related files/contracts changed upstream
- [ ] Security review completed for touched surfaces: authz, tenant isolation, injection/XSS/prompt-injection, trust boundaries, and privilege escalation
- [ ] Performance and scale impact reviewed for hot paths, traversal, pagination, caching, or repeated full loads
- [ ] Any exception to default-secure behavior is optional, documented, and justified per [docs/CHANGE_GUARDRAILS.md](../docs/CHANGE_GUARDRAILS.md)

## Exceptions
<!-- Leave `None` if not applicable. Otherwise document the relaxation and why it is acceptable. -->

- None
