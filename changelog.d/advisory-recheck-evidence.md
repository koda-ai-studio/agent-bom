### Fixed

- `report rescan` now identifies its output as a baseline-version advisory recheck, not installed-state remediation verification. Failed or skipped lookups retain unverified advisories and exit 2; newly reported advisories also fail the gate.
