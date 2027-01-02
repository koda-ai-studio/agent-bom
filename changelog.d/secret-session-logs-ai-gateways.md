### Added

- Flag LiteLLM, Open WebUI, Ollama and similar AI gateways that a Compose file publishes on every host interface (COMPOSE-012), at high severity when Open WebUI sign-in is disabled.

### Fixed

- Scan `.jsonl` files for secrets, so `agent-bom secrets ~/.claude/projects` inspects coding-assistant session history instead of reporting no eligible files.
- Report every credential type on a line. A minified JSON or log line previously showed only the first, and a placeholder could hide a real key beside it.
