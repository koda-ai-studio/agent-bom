### Fixed

- Sample quickstart now points to project-scoped dashboard activation, retaining the real project's report and graph outside its source tree.
- Findings CLI and runtime evidence ingestion resolve the current API client when called, preventing lazy imports from retaining a temporary client replacement across tests.
