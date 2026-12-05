### Changed
- The findings queue opens with a severity count strip (Critical, High, Medium, Low, Unscored, plus KEV and Reachable). Counts come from the server's facets for the whole filtered query, not the loaded page, and clicking a count applies that filter.
- Each finding row leads with the advisory summary, or "Vulnerable package: <name> <version>" when none is recorded, with the advisory ID and OSV link on a smaller line below. Occurrences show as a compact "N assets" badge that still expands the per-asset list.
- Rows show "Verify fix" only when the scanner recorded a verify command, and the button copies it. Investigate, Request exception and Copy ID move into a row menu; the exception capability check and the "Approval pending" state are unchanged.
- The reach cell shows "Reachable · N hops" on one line, with the reaching source in its tooltip, and names how many agents and credentials a finding reaches, with the full list in a tooltip. The remediation cell shows the lifecycle only when it adds information (reopened, resolved, stale), not "Open" on every row. Repeated "Unavailable", "SLA unavailable", "Attestation unavailable" and "No verify command" text is replaced by an em dash whose tooltip gives the reason.

### Fixed
- In the grouped findings list, the `reachability` and `exploit_intelligence` facets now count canonical issues in the selected lane and severity filter, the same unit and scope as the `severity` facet, instead of raw occurrences across every lane. An issue is reachable or KEV when any of its occurrences is. `facet_metadata.signal_basis` names the unit. The KEV and Reachable counts in the strip now reconcile with the severity total.

### Added
- A grouping control (All, By asset, By agent) groups the rows on the current page under collapsible headers with severity counts. It is labeled as page-scoped, never loads more findings to group, and the choice is saved like the column preferences.
- Row checkboxes and select-all-on-page open a bulk bar to export the selected rows as CSV or JSON from the data already loaded, or to request an exception for each selected finding through the existing per-finding exception request. CSV cells that a spreadsheet would run as a formula are prefixed with a quote.

### Docs
- The product screenshots add a light-theme findings queue capture.
