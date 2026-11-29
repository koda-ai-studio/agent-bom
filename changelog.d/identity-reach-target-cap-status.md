### Fixed
- Identity reach and workload pivot analysis now report `limited` with reason `target_cap_reached` (and `identities_over_target_cap`) when an identity reaches more targets than the per-identity cap, instead of `complete` while silently dropping paths.
