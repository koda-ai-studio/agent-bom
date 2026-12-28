#!/usr/bin/env bash
set -euo pipefail

if ! command -v git >/dev/null 2>&1; then
  echo "git is required" >&2
  exit 1
fi

BRANCH="${1:-$(git branch --show-current)}"
BASE_REF="${2:-origin/main}"

if [[ -z "${BRANCH}" || "${BRANCH}" == main || "${BRANCH}" == -* ]]; then
  echo "usage: scripts/refresh-pr-branch.sh <branch> [base-ref]" >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "working tree is not clean; commit or stash changes first" >&2
  exit 1
fi

CURRENT_BRANCH="$(git branch --show-current)"

cleanup() {
  if [[ -n "${CURRENT_BRANCH}" && "$(git branch --show-current)" != "${CURRENT_BRANCH}" ]]; then
    git checkout "${CURRENT_BRANCH}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Fetching latest refs..."
git fetch origin

echo "Checking out ${BRANCH}..."
git checkout "${BRANCH}"
remote_head="$(git rev-parse "refs/remotes/origin/${BRANCH}")"
before="$(git rev-parse HEAD)"
# A web update can be the sole remote change. Inspect its parents and tree
# without checking it out. Never replay a collaborator's unpublished work.
if [[ "$(git show -s --format=%P "${remote_head}")" == "${before} $(git rev-parse --verify "${BASE_REF}^{commit}")" ]]; then
  before="${remote_head}"
elif ! git merge-base --is-ancestor "${remote_head}" HEAD; then
  echo "Remote work is missing locally. Inspect and integrate it before refreshing." >&2
  exit 1
fi

# A default rebase can silently drop edits made in a merge commit. Only
# flatten a single, reproducible update from the base branch. Refuse conflict
# resolutions, unrelated merges and any other tree that needs human review.
merges="$(git rev-list --merges "${BASE_REF}..${before}")"
replay=("${BASE_REF}")
if [[ -n "${merges}" ]]; then
  if [[ "${merges}" == *$'\n'* ]] || git rev-parse -q --verify "${merges}^3" >/dev/null ||
     ! git merge-base --is-ancestor "${merges}^2" "${BASE_REF}" ||
     ! tree="$(git merge-tree --write-tree "${merges}^1" "${merges}^2")" ||
     [[ "${tree}" != "$(git rev-parse "${merges}^{tree}")" ]]; then
    echo "Review merge changes locally. Only an exact automatic base update can be replayed." >&2
    exit 1
  fi
  replay=(--force-rebase "${BASE_REF}")
fi

echo "Rebasing ${BRANCH} onto ${BASE_REF}..."
git rebase --gpg-sign "${replay[@]}"
if [[ -n "${merges}" ]] && git merge-base --is-ancestor "${BASE_REF}" "${before}" &&
   ! git diff --quiet "${before}" HEAD; then
  echo "Replay changed the already updated tree. Inspect ${before} before publishing." >&2
  exit 1
fi
commits="$(git rev-list "${BASE_REF}..HEAD")"
if [[ -z "${commits}" ]]; then
  echo "No PR commits remain after rebasing. Skipping push." >&2
  exit 1
fi
while IFS= read -r commit; do
  if [[ "$(git log -1 --format='%G?' "${commit}")" != G ]]; then
    echo "Cannot verify ${commit} locally. Check the signing key and trusted signers before pushing." >&2
    exit 1
  fi
  trailers="$(git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "${commit}")"
  author="$(git log -1 --format='%an <%ae>' "${commit}")"
  committer="$(git log -1 --format='%cn <%ce>' "${commit}")"
  if ! grep -Fxiq -e "${author}" -e "${committer}" <<< "${trailers}"; then
    echo "Missing matching DCO trailer on ${commit}. Review the commit and repair the sign-off before pushing." >&2
    exit 1
  fi
done <<< "${commits}"

echo "Pushing refreshed head with force-with-lease..."
git push --force-with-lease="refs/heads/${BRANCH}:${remote_head}" origin "HEAD:refs/heads/${BRANCH}"

echo
echo "Safe refresh complete."
echo "- branch: ${BRANCH}"
echo "- base: ${BASE_REF}"
echo "- new head: $(git rev-parse HEAD)"
echo
echo "Do not click GitHub 'Update branch' after this push."
