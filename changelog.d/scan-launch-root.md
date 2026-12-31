### Fixed

- Resolve relative MCP launch paths from the scanned project instead of the current directory. Scans no longer miss credential reach or report packages from an unrelated project. Paths with no known project stay unresolved.
- Deny gateway calls within one recovery window each when the control plane is unavailable, instead of queuing one window behind another.
- Keep the privilege escalation flag when a role grants too many resources to list. The graph still reports the analysis as limited.
- Order recent firewall decisions by time and keep "last seen" at the newest decision.
