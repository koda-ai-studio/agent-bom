#!/usr/bin/env bash
# Run in the checkout being measured, including the separate base worktree.
set -euo pipefail
report=${1:?report path required}
uv sync --frozen --extra api --extra postgres --extra mcp-server --extra oidc
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
for source in osv pypi; do
  output="$scratch/$source.json"
  status=0
  uv run --with pip-audit pip-audit --ignore-vuln CVE-2026-3219 \
    -s "$source" --format json --output "$output" || status=$?
  # Exit 1 with a report means findings. The delta/strict gate evaluates them.
  if [[ -s "$output" ]]; then
    if (( status > 1 )); then
      echo "::error::pip-audit failed with status $status"
      exit "$status"
    fi
    mv -f -- "$output" "$report"
    exit 0
  fi
  echo "::warning::pip-audit produced no report from $source (exit $status)"
done
echo "::error::Neither advisory source produced a pip-audit report"
exit 2
