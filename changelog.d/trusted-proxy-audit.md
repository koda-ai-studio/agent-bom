### Fixed

- Fail closed when the trusted proxy authentication audit write fails. Protected reads and writes return HTTP 503 with a five-second retry hint until the audit store recovers.
