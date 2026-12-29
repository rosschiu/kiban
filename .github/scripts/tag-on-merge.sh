#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tags v<VERSION> at $GITHUB_SHA unless the tag exists, then makes sure release.yml and docs.yml
# have a run for it. A workflow that has a run is left alone, so re-running the job finishes what
# a failed dispatch left undone and starts nothing twice.
set -euo pipefail

tag="v$(tr -d '[:space:]' < VERSION)"

if git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null 2>&1; then
  echo "$tag already exists"
else
  git config user.name github-actions
  git config user.email github-actions@github.com
  git tag -a "$tag" -m "$tag" "$GITHUB_SHA"
  git push origin "$tag"
fi

# ensure_run <workflow> [gh workflow run arguments]: up to five attempts. The run list is read
# before each one, because GitHub can answer an error for a dispatch it accepted.
ensure_run() {
  local workflow=$1 attempt runs
  shift
  for attempt in 1 2 3 4 5; do
    [ "$attempt" = 1 ] || sleep "${RETRY_DELAY:-20}"
    runs=$(gh run list --workflow "$workflow" --branch "$tag" --limit 1 --json databaseId --jq length) || continue
    if [ "$runs" != 0 ]; then
      echo "$workflow has a run for $tag"
      return 0
    fi
    if gh workflow run "$workflow" --ref "$tag" "$@"; then
      echo "started $workflow for $tag"
      return 0
    fi
  done
  echo "could not start $workflow for $tag; re-run this job" >&2
  return 1
}

failed=0
ensure_run release.yml -f tag="$tag" -f full=true || failed=1
ensure_run docs.yml || failed=1
exit "$failed"
