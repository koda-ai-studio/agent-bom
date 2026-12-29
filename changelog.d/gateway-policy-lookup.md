### Fixed

- Keep the gateway event loop responsive during slow conditional access, JIT grant and drift lookups. Each tool call still waits for its policy decision.
