### Added

- Trace credential exposure from an agent's recorded configuration in the Investigation dashboard. Switch between references, inspect the two links and their shared finding, and review remediation steps. The view reports partial coverage and keeps runtime use unverified.

- Open the selected credential binding from a ranked project path. Check the recorded relationships on demand and reuse them when switching references.

### Fixed

- Exclude inactive assets and duplicate tool links from credential investigations. Keep the ranked graph visible when the selected binding cannot be verified.
- Expand server tools and credentials only when the selected agent has an outgoing use relationship. Reuse the recorded server memberships when checking shared connections.
- Clarify that offline quickstart skips package vulnerability checks. Online sample scans can include vulnerability findings.
- Preserve the affected agent and graph origin in Findings when inbound reachability has no verdict.
