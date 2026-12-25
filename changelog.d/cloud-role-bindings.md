### Added

- In the dashboard, open Investigation → Bindings to review recorded Azure and GCP roles, assignment references, conditions and scopes. These direct assignments are excluded from reachability. Use Defend to review least-privilege changes and rescan the same scope to verify them.
- Switch between roles, evidence, activity and remediation beside the graph. Hide the map or inspector to give the other more space.

### Fixed

- AWS inventory now resolves EC2 instance profiles to the recorded IAM role, including role paths. Combined EC2 and IAM collection uses one paginated `iam:ListInstanceProfiles` listing when needed. Missing or conflicting membership leaves the link unconfirmed and reports a warning.
- Search inventory by a full graph asset ID. Labels and attributes still match literal text. The results, facets and linked finding counts use the same tenant and scan.
