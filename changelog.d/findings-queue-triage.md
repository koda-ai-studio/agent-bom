### Changed
- The findings queue opens with a severity count strip (Critical, High, Medium, Low, Unscored, plus KEV and Reachable). Counts come from the server's facets for the whole filtered query, not the loaded page, and clicking a count applies that filter.
- Each finding row leads with a plain-language title built from its summary, or from its package, version and type, with the advisory ID and OSV link on a smaller line below. Occurrences show as a compact "N assets" badge that still expands the per-asset list.
- Rows show "Verify fix" only when the scanner recorded a verify command, and the button copies it. Investigate, Request exception and Copy ID move into a row menu; the exception capability check and the "Approval pending" state are unchanged.
- The reach cell names how many agents and credentials a finding reaches, with the full list in a tooltip. Repeated "Unavailable", "SLA unavailable", "Attestation unavailable" and "No verify command" text is replaced by an em dash whose tooltip gives the reason.

### Added
- A grouping control (All, By asset, By agent) groups the rows on the current page under collapsible headers with severity counts. It is labeled as page-scoped, never loads more findings to group, and the choice is saved like the column preferences.
- Row checkboxes and select-all-on-page open a bulk bar to export the selected rows as CSV or JSON from the data already loaded, or to request an exception for each selected finding through the existing per-finding exception request. CSV cells that a spreadsheet would run as a formula are prefixed with a quote.

### Docs
- The product screenshots add a light-theme findings queue capture.
