#!/usr/bin/env bash
# Keep approved auto-merge PRs moving when `main` advances.
#
# Branch protection requires PR branches to be up to date with `main`. GitHub's
# auto-merge does not always refresh queued PRs promptly, and the UI "Update
# branch" path can leave canceled or missing checks. This script updates stale
# same-repo PR heads and then invokes the stranded-check retrigger so required
# checks attach to the new head. Refresh pushes must use a non-GITHUB_TOKEN
# credential for unattended pull_request checks.
#
# Usage:
#   scripts/refresh_ready_prs.sh
#   PR_NUMBER=2321 scripts/refresh_ready_prs.sh
#   DRY_RUN=true scripts/refresh_ready_prs.sh

set -euo pipefail

REPO="${GH_REPO:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"
BASE_BRANCH="${BASE_BRANCH:-main}"
PR_NUMBER="${PR_NUMBER:-}"
MIN_AGE_MINUTES="${MIN_AGE_MINUTES:-3}"
REQUIRE_AUTO_MERGE="${REQUIRE_AUTO_MERGE:-true}"
DRY_RUN="${DRY_RUN:-false}"
REQUIRED_CHECK="${REQUIRED_CHECK:-Lint and Type Check}"
REQUIRED_CHECKS="${REQUIRED_CHECKS:-${REQUIRED_CHECK}}"
AUTOMATION_SSH_SIGNING_KEY="${AUTOMATION_SSH_SIGNING_KEY:-}"
AUTOMATION_COMMIT_EMAIL="${AUTOMATION_COMMIT_EMAIL:-34316639+msaad00@users.noreply.github.com}"
AUTOMATION_COMMIT_NAME="${AUTOMATION_COMMIT_NAME:-github-actions[bot]}"

if [[ ! "$MIN_AGE_MINUTES" =~ ^(0|[1-9][0-9]{0,5})$ ]]; then
  echo "Use whole minutes for the refresh delay." >&2
  exit 1
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "gh is required" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

now_epoch() {
  date -u +%s
}

date_epoch() {
  local value="$1"
  date -u -d "$value" +%s 2>/dev/null || date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "$value" +%s
}

list_prs() {
  if [ -n "${PR_NUMBER}" ]; then
    printf '%s\n' "${PR_NUMBER}"
    return
  fi

  gh pr list \
    --repo "${REPO}" \
    --state open \
    --base "${BASE_BRANCH}" \
    --limit 100 \
    --json number,isDraft \
    --jq '.[] | select(.isDraft == false) | .number'
}

base_sha() {
  gh api "repos/${REPO}/git/ref/heads/${BASE_BRANCH}" --jq .object.sha
}

commits_missing_from_head() {
  local head_sha="$1"
  local base_sha="$2"
  gh api "repos/${REPO}/compare/${head_sha}...${base_sha}" --jq .ahead_by
}

push_url() {
  if [ -n "${GIT_PUSH_URL:-}" ]; then
    printf '%s\n' "${GIT_PUSH_URL}"
  elif [ -n "${GH_TOKEN:-}" ]; then
    printf 'https://github.com/%s.git\n' "${REPO}"
  else
    printf 'git@github.com:%s.git\n' "${REPO}"
  fi
}

configure_signed_commits() {
  local repo_dir="$1"
  local pubkey_path agent_env

  if [ -z "${AUTOMATION_SSH_SIGNING_KEY}" ]; then
    echo "AUTOMATION_SSH_SIGNING_KEY is required to refresh protected PR branches without creating unsigned commits." >&2
    return 1
  fi

  agent_env="$(ssh-agent -a "${repo_dir}/.git/agent.sock" -s)" || return 1
  eval "${agent_env}" >/dev/null || return 1
  ssh-add - <<< "${AUTOMATION_SSH_SIGNING_KEY}" >/dev/null || return 1
  pubkey_path="${repo_dir}/.git/refresh.pub"
  ssh-add -L > "${pubkey_path}" || return 1
  printf '%s ' "${AUTOMATION_COMMIT_EMAIL}" > "${pubkey_path}.allowed" || return 1
  cat "${pubkey_path}" >> "${pubkey_path}.allowed" || return 1
  git -C "${repo_dir}" config user.name "${AUTOMATION_COMMIT_NAME}" || return 1
  git -C "${repo_dir}" config user.email "${AUTOMATION_COMMIT_EMAIL}" || return 1
  git -C "${repo_dir}" config gpg.format ssh || return 1
  git -C "${repo_dir}" config user.signingkey "${pubkey_path}" || return 1
  git -C "${repo_dir}" config gpg.ssh.allowedSignersFile "${pubkey_path}.allowed"
}

# The trusted refresh job may opt in one GitHub user by immutable node ID.
# Keep the same authorization path on both reads, including if approval lapses.
review_gate() {
  jq -er --arg owner "${REFRESH_REPAIR_AUTHOR_ID:-}" --arg only "${REFRESH_ONLY:-false}" '
    if .reviewDecision == "APPROVED" then "approved"
    elif .reviewDecision == "REVIEW_REQUIRED" and $only == "true" and
         $owner != "" and .author.id == $owner then "repair"
    else "skip" end'
}

# Only GitHub's exact trailer-free web update is eligible. A subject line or
# a committer email alone cannot attest that GitHub produced the merge.
web_update_parents() {
  local head="$1" ref="$2" gate="$3"
  # shellcheck disable=SC2016
  gh api graphql -F sha="$head" -f owner="${REPO%%/*}" -f name="${REPO#*/}" -f query='
    query($owner:String!, $name:String!, $sha:GitObjectID!) {
      repository(owner:$owner,name:$name) {
        object(oid:$sha) { ... on Commit {
          oid message signature { isValid wasSignedByGitHub }
          parents(first:3) { nodes { oid author { user { id } } signature { isValid } } }
        } }
      }
    }' --jq '.data.repository.object' |
    jq -er --arg gate "$gate" --arg owner "${REFRESH_REPAIR_AUTHOR_ID:-}" \
      --arg head "$head" --arg subject "Merge branch '${BASE_BRANCH}' into ${ref}" '
      if .oid != $head then error("Unexpected commit response")
      elif .signature.isValid == true and .signature.wasSignedByGitHub == true and
           ($gate == "approved" or (.parents.nodes[0].author.user.id == $owner and
            .parents.nodes[0].signature.isValid == true)) and
           .message == $subject and (.parents.nodes | length) == 2 and
           all(.parents.nodes[]; .oid | test("^[0-9a-f]{40}$"))
      then [.parents.nodes[].oid] | join(" ")
      else "none" end'
}

# Reproduce the update from the fetched objects, including when main advanced
# again. A later ordinary refresh can bring the repaired tip up to date.
verified_update_tree() {
  local dir="$1" head="$2" base="$3" first="$4" second="$5" tree
  [[ "$(git -C "$dir" show -s --format=%P "$head")" == "$first $second" ]] || return 1
  git -C "$dir" merge-base --is-ancestor "$second" "$base" || return 1
  tree="$(git -C "$dir" merge-tree --write-tree "$first" "$second")" || return 1
  [[ "$tree" == "$(git -C "$dir" rev-parse "$head^{tree}")" ]] || return 1
  printf '%s\n' "$tree"
}

# The caller tests the return code in an if statement, which disables bash's
# errexit inside these functions. Stop explicitly before publishing on failure.
refresh_pr_with_signed_merge() (
  local pr="$1" head_ref="$2" head_sha="$3" parents="$4" gate="$5" first second
  local require_auto="$REQUIRE_AUTO_MERGE"
  local tmp_dir remote_url actual_head trailer tree base merge current

  unset SSH_AGENT_PID SSH_AUTH_SOCK
  tmp_dir="$(mktemp -d)" || return 1
  trap 'if [[ -n "${SSH_AGENT_PID:-}" ]]; then ssh-agent -k >/dev/null; fi; rm -rf "${tmp_dir}"' EXIT
  remote_url="$(push_url)" || return 1

  git -C "${tmp_dir}" init -q || return 1
  git -C "${tmp_dir}" remote add origin "${remote_url}" || return 1
  git -C "${tmp_dir}" -c credential.helper= -c 'credential.helper=!gh auth git-credential' fetch --no-tags origin \
    "refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}" \
    "refs/heads/${head_ref}:refs/remotes/origin/${head_ref}" || return 1

  actual_head="$(git -C "${tmp_dir}" rev-parse "refs/remotes/origin/${head_ref}")" || return 1
  if [ "${actual_head}" != "${head_sha}" ]; then
    echo "PR #${pr}: head changed while preparing refresh (${head_sha} -> ${actual_head}); next run will retry."
    return 0
  fi

  # Do not check out untrusted PR files into the signing environment.
  base="$(git -C "${tmp_dir}" rev-parse "refs/remotes/origin/${BASE_BRANCH}")" || return 1
  first="$actual_head"
  second="$base"
  [[ "$gate" == approved || ( "$gate" == repair && "$parents" != none ) ]] || return 1
  if [[ "$parents" != none ]]; then
    require_auto=false
    read -r first second <<< "$parents" || return 1
    tree="$(verified_update_tree "$tmp_dir" "$actual_head" "$base" "$first" "$second")" || {
      echo "PR #$pr: cannot reproduce web update $actual_head. Review manually." >&2
      return 1
    }
    echo "PR #$pr: replacing verified web update $actual_head with identical tree and parents."
  else
    tree="$(git -C "$tmp_dir" merge-tree --write-tree "$first" "$second")" || return 1
  fi
  configure_signed_commits "${tmp_dir}" || return 1
  merge="$(git -C "${tmp_dir}" commit-tree -S "$tree" -p "$first" -p "$second" \
    -m "Merge ${BASE_BRANCH} into PR #${pr}" \
    -m "Signed-off-by: ${AUTOMATION_COMMIT_NAME} <${AUTOMATION_COMMIT_EMAIL}>")" || return 1
  git -C "${tmp_dir}" verify-commit "$merge" || return 1
  trailer="$(git -C "${tmp_dir}" log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$merge")" || return 1
  if [[ "${trailer}" != "${AUTOMATION_COMMIT_NAME} <${AUTOMATION_COMMIT_EMAIL}>" ]]; then
    echo "PR #${pr}: refresh commit lacks the signing identity's DCO trailer." >&2
    return 1
  fi
  # Recheck eligibility after the fetch and signing window. A lease protects
  # against subsequent head changes, but cannot protect queue membership.
  # GraphQL variables must reach GitHub literally.
  # shellcheck disable=SC2016
  current="$(gh api graphql -F number="$pr" -f owner="${REPO%%/*}" -f name="${REPO#*/}" -f query='
    query($owner:String!, $name:String!, $number:Int!) {
      repository(owner:$owner,name:$name) {
        pullRequest(number:$number) {
          state isDraft isInMergeQueue isCrossRepository headRefName baseRefName
          headRefOid baseRefOid reviewDecision author { ... on User { id } } autoMergeRequest { enabledAt }
        }
      }
    }' --jq '.data.repository.pullRequest')" || return 1
  jq -e '(.isInMergeQueue | type) == "boolean"' <<< "$current" >/dev/null || return 1
  if [[ "$(review_gate <<< "$current")" != "$gate" ]] ||
    ! jq -e --arg ref "$head_ref" --arg target "$BASE_BRANCH" \
      --arg head "$actual_head" --arg base "$base" --arg auto "$require_auto" '
      .state == "OPEN" and .isDraft == false and .isInMergeQueue == false and
      .isCrossRepository == false and .headRefName == $ref and .baseRefName == $target and
      .headRefOid == $head and .baseRefOid == $base and
      ($auto == "false" or .autoMergeRequest != null)' <<< "$current" >/dev/null; then
    echo "PR #${pr}: no longer eligible. Leaving the branch unchanged."
    return 0
  fi
  GH_TOKEN="${REFRESH_TOKEN:-${GH_TOKEN:-}}" git -C "${tmp_dir}" \
    -c credential.helper= -c 'credential.helper=!gh auth git-credential' push \
    --force-with-lease="refs/heads/${head_ref}:${head_sha}" \
    origin \
    "${merge}:refs/heads/${head_ref}" || return 1
  echo "PR #${pr}: Published ${merge}. Check signatures, DCO and code-owner approval on this revision."
)

refresh_pr() {
  local pr="$1"
  local info
  local base_ref head_owner updated_at age_seconds auto_merge review head_sha head_ref
  local repo_owner missing now updated_epoch

  [[ "$pr" =~ ^[1-9][0-9]*$ ]] || return 1
  info="$(gh pr view "${pr}" \
    --repo "${REPO}" \
    --json number,author,state,isCrossRepository,isDraft,baseRefName,headRefName,headRefOid,headRepositoryOwner,updatedAt,reviewDecision,autoMergeRequest,url)" || return 1

  base_ref="$(jq -r '.baseRefName' <<< "${info}")"
  head_owner="$(jq -r '.headRepositoryOwner.login' <<< "${info}")"
  updated_at="$(jq -r '.updatedAt' <<< "${info}")"
  auto_merge="$(jq -r '.autoMergeRequest != null' <<< "${info}")"
  review="$(review_gate <<< "$info")" || return 1
  head_sha="$(jq -r '.headRefOid' <<< "${info}")"
  head_ref="$(jq -r '.headRefName' <<< "${info}")"
  repo_owner="${REPO%%/*}"

  if ! jq -e '.state == "OPEN" and .isCrossRepository == false and .isDraft == false' <<< "$info" >/dev/null ||
     [[ "$head_ref" == "$BASE_BRANCH" || "$review" == skip ]]; then
    echo "PR #${pr}: ineligible for refresh or verified update repair."
    return 0
  fi
  git check-ref-format "refs/heads/$head_ref" || return 1
  [[ "$head_sha" =~ ^[a-f0-9]{40}$ ]] || return 1
  if [ "${base_ref}" != "${BASE_BRANCH}" ]; then
    echo "PR #${pr}: targets ${base_ref}, not ${BASE_BRANCH}; skipping."
    return 0
  fi

  if [ "${head_owner}" != "${repo_owner}" ]; then
    echo "PR #${pr}: fork-owned branch (${head_owner}/${head_ref}), skipping."
    return 0
  fi

  now="$(now_epoch)"
  updated_epoch="$(date_epoch "${updated_at}")" || return 1
  age_seconds=$((now - updated_epoch))
  if [ "${age_seconds}" -lt $((60 * MIN_AGE_MINUTES)) ]; then
    echo "PR #${pr}: updated ${age_seconds}s ago, skipping until it settles."
    return 0
  fi

  local base parents=none
  if [[ "${REFRESH_ONLY:-false}" == true ]]; then
    parents="$(web_update_parents "$head_sha" "$head_ref" "$review")" || return 1
  fi
  if [[ "$review" == repair && "$parents" == none ]]; then
    echo "PR #$pr: review pending without an eligible web update."
    return 0
  fi
  if [[ "$parents" == none && "$REQUIRE_AUTO_MERGE" == true && "$auto_merge" != true ]]; then
    echo "PR #${pr}: auto-merge not enabled, skipping."
    return 0
  fi

  base="$(base_sha)" || return 1
  missing="$(commits_missing_from_head "${head_sha}" "$base")" || return 1
  [[ "$missing" =~ ^[0-9]+$ ]] || return 1
  if [[ "$parents" != none ]]; then
    echo "PR #$pr: checking GitHub update for missing sign-off."
  elif [ "${missing}" -eq 0 ]; then
    if [[ "${REFRESH_ONLY:-false}" == true ]]; then return 0; fi
    echo "PR #${pr}: already contains current ${BASE_BRANCH}; checking for stranded CI."
    REQUIRED_CHECKS="${REQUIRED_CHECKS}" scripts/retrigger_stranded_pr.sh "${pr}"
    return 0
  else
    echo "PR #${pr}: ${missing} ${BASE_BRANCH} commit(s) missing; refreshing ${head_ref}."
  fi
  if [ "${DRY_RUN}" = "true" ]; then
    echo "PR #${pr}: dry-run, would sign and sign off a local merge."
    return 0
  fi

  refresh_pr_with_signed_merge "${pr}" "${head_ref}" "${head_sha}" "$parents" "$review"
}

checked=0
refreshed=0

prs="$(list_prs)"
while IFS= read -r pr; do
  [ -n "${pr}" ] || continue
  checked=$((checked + 1))
  if refresh_pr "${pr}"; then
    refreshed=$((refreshed + 1))
  else
    echo "PR #${pr}: refresh failed, continuing." >&2
  fi
done <<< "$prs"

echo
echo "Summary: ${checked} PR(s) inspected, ${refreshed} completed without fatal errors."
[[ "${checked}" -eq "${refreshed}" ]]
