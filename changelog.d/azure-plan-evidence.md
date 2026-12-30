### Fixed

- Azure CIS Defender checks now distinguish unavailable pricing from disabled plans. Denied and throttled requests report incomplete evaluations, including interrupted settings and contact lists. Confirmed disabled auto-provisioning remains visible after a later read failure.
- Azure CIS checks 2.12 and 2.13 share one contact read per subscription. Malformed addresses and unknown alert thresholds report incomplete evidence instead of passing.
