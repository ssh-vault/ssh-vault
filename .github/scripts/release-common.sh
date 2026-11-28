#!/usr/bin/env bash

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

stable_version() {
  [[ "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
}

require_main_ancestor() {
  git merge-base --is-ancestor refs/remotes/origin/main "$GITHUB_SHA" ||
    fail 'The release commit must contain main so it can be fast-forwarded'
}

highest_tag() {
  local refs
  refs=$(git ls-remote --refs --tags "https://github.com/${GITHUB_REPOSITORY}.git") || return
  awk '{sub("^refs/tags/", "", $2); if ($2 ~ /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) print $2}' <<< "$refs" |
    sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1
}

require_new_version() {
  local highest
  highest=$(highest_tag) || fail 'Unable to list release tags'
  if [[ -n "$highest" && ( "$VERSION" == "$highest" || "$(printf '%s\n%s\n' "$highest" "$VERSION" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" != "$VERSION" ) ]]; then
    fail "Version $VERSION must be above the highest tag $highest"
  fi
}

# Only the newest stable tag can be delivered to the downstream services.
current_release() {
  local highest tag release
  highest=$(highest_tag) || fail 'Unable to list release tags'
  if [[ "$highest" != "$VERSION" ]]; then
    if [[ -n "$highest" && "$(printf '%s\n%s\n' "$highest" "$VERSION" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" == "$highest" ]]; then
      echo "Release $VERSION was superseded by $highest" >&2
      return 1
    fi
    fail "Expected published tag $VERSION, found $highest"
  fi
  tag=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$VERSION" --jq '.object | select(.type == "commit").sha') ||
    fail 'Unable to read release tag'
  [[ "$tag" == "$GITHUB_SHA" ]] || fail "Tag $VERSION points to the wrong commit"
  release=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$VERSION") || fail 'Unable to read GitHub Release'
  jq -e '.immutable and (.draft | not) and (.prerelease | not)' <<< "$release" >/dev/null ||
    fail "Release $VERSION must be immutable and public"
}

download_assets() {
  local directory=$1 file checksum
  shift
  mkdir -p "$directory"
  for file in SHA256SUMS "$@"; do
    gh release download "$VERSION" --repo "$GITHUB_REPOSITORY" --pattern "$file" --dir "$directory"
  done
  (
    cd "$directory" || exit 1
    sha256sum --check --ignore-missing SHA256SUMS
    for file in "$@"; do
      checksum=$(sha256sum -- "$file")
      grep -Fqx "$checksum" SHA256SUMS
    done
  )
}
