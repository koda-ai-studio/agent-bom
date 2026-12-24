### Changed

- Run browser regression tests once per workflow, with graph paint measurements isolated from other browser workers. Summarize dashboard and correctness results in the workflow run.
- Limit automated PR recovery to trusted main runs. Routine PR updates start their own checks.
