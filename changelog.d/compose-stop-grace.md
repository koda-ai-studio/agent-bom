### Fixed
- The shipped Docker Compose files give the API 60 s to stop (`stop_grace_period`), matching the Helm grace period, so the 25 s drain is no longer cut off by Docker's 10 s default. The Docker guide documents `--stop-timeout 60` and ECS `stopTimeout`.
