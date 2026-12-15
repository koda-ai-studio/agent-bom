### Fixed
- The end-of-scan top fixes name the worst severity each upgrade clears and why it got its priority tier, so a high-severity fix tiered P3 (not known exploited, no credential reach) no longer reads as low priority.
- The `--fail-on-severity` exit reason names the tripping finding's own category, such as `plaintext secret`, instead of a broad bucket like `PROMPT_SECURITY`, and on a severity tie names the highest-risk finding, the same one the top risks lead with.
- A project scan no longer says it auto-detected agent and AI inventory surfaces that a manifest only enabled, and a project with no source files reports that as a plain result rather than a warning.
