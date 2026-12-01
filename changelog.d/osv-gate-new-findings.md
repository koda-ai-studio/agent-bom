### CI
- The OSV lockfile gate on pull requests and in the merge queue now fails only on fixable advisories the change introduces. An advisory published against a dependency already on main no longer rejects every queued pull request; pushes to main, the nightly run and the release gate still fail on any fixable advisory, and Dependabot security updates open the fix.
