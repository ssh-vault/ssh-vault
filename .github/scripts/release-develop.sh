#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
source .github/scripts/release-common.sh

repo=ssh-vault/ssh-vault
case "${1:-}" in
  check) publish=false ;;
  publish) publish=true ;;
  *) fail 'Expected check or publish' ;;
esac

require_origin() {
  local url=${1%/}
  case "${url%.git}" in
    "git@github.com:$repo"|"ssh://git@github.com/$repo"|"https://github.com/$repo") ;;
    *) fail "Expected origin to point to $repo on GitHub.com" ;;
  esac
}

require_origin "$(git remote get-url --all origin)"
if [[ "$publish" == true ]]; then
  require_origin "$(git remote get-url --push --all origin)"
  [[ "$(gh api --hostname github.com "repos/$repo/immutable-releases" --jq .enabled)" == true ]] ||
    fail 'Enable immutable releases before publishing. See RELEASING.md.'
fi

git fetch --quiet origin refs/heads/develop
sha=$(git rev-parse FETCH_HEAD)
bash .github/scripts/ci-ok-status.sh "$repo" "$sha"

run=$(gh api --hostname github.com --method POST "repos/$repo/actions/workflows/release.yml/dispatches" \
  -H 'X-GitHub-Api-Version: 2026-03-10' -f ref=develop -f "inputs[expected_sha]=$sha" \
  -F "inputs[publish]=$publish" --jq .workflow_run_id)
[[ "$run" =~ ^[0-9]+$ ]] ||
  fail "Dispatch returned no run ID. Check Actions for $sha before retrying."
echo "Release run for $sha: https://github.com/$repo/actions/runs/$run"
gh run watch "$run" --repo "$repo" --exit-status

if [[ "$publish" == true ]]; then
  if ! bash .github/scripts/ci-ok-status.sh "$repo" "$sha" ||
    ! git push --no-follow-tags origin "$sha:refs/heads/main"; then
    fail "The release succeeded for $sha. Once CI OK passes and main can fast-forward, run: git push --no-follow-tags origin $sha:refs/heads/main"
  fi
fi
