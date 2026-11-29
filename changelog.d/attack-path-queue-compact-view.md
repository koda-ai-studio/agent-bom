### Changed
- `GET /v1/graph/attack-paths?view=compact` returns the same queue page with each hop entity, hop receipt, relationship and repeated evidence object sent once instead of once per path, about 45% fewer bytes on a 100-path page. The dashboard's attack-path queue uses it. `view=full` stays the default, so existing clients are unaffected.
