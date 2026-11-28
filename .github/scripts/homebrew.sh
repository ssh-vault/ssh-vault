#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

mode=$1
stable_version "$VERSION" || fail 'Use a stable X.Y.Z release tag'
case "$mode" in
  publish) if ! current_release; then exit 0; fi ;;
  check) gh api "repos/$GITHUB_REPOSITORY/releases/tags/$VERSION" --jq .tag_name ;;
  *) fail 'Expected check or publish' ;;
esac

url="https://github.com/$GITHUB_REPOSITORY/archive/refs/tags/${VERSION}.tar.gz"
archive=$(mktemp)
trap 'rm -f -- "$archive"' EXIT
curl --fail --silent --show-error --location --retry 3 --max-time 60 --output "$archive" "$url"
digest=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
formula=$(curl --fail --silent --show-error --retry 2 --max-time 30 https://formulae.brew.sh/api/formula/ssh-vault.json)
if jq -e --arg url "$url" --arg sha "$digest" '.urls.stable | .url == $url and .checksum == $sha' <<< "$formula" >/dev/null; then
  echo "Homebrew already uses the verified $VERSION source"
  exit 0
fi

current=$(jq -er '.versions.stable' <<< "$formula")
if [[ "$current" == "$VERSION" ]]; then
  fail "Homebrew already has $VERSION with a different source URL or checksum"
fi

args=(bump-formula-pr homebrew/core/ssh-vault "--url=$url" "--sha256=$digest" "--message=Update ssh-vault to $VERSION." --no-browse)
if [[ "$mode" == check ]]; then
  args+=(--write-only --no-audit)
else
  : "${HOMEBREW_GITHUB_API_TOKEN:?Set COMMITTER_TOKEN in the release environment}"
  publisher=$(GH_TOKEN="$HOMEBREW_GITHUB_API_TOKEN" gh api user --jq .login)
  prs=$(gh api --method GET repos/Homebrew/homebrew-core/pulls -f state=all \
    -f "head=$publisher:bump-ssh-vault-$VERSION")
  pr=$(jq -r 'map(select(.state == "open" or .merged_at != null)) | .[0].number // empty' <<< "$prs")
  if [[ -n "$pr" ]]; then
    patch=$(gh api "repos/Homebrew/homebrew-core/pulls/$pr/files" \
      --jq '.[] | select(.filename == "Formula/s/ssh-vault.rb").patch')
    if ! grep -Fqx "+  url \"$url\"" <<< "$patch" || ! grep -Fqx "+  sha256 \"$digest\"" <<< "$patch"; then
      fail "Existing Homebrew PR $pr has a different source URL or checksum"
    fi
    echo "Homebrew PR $pr already contains the verified update"
    exit 0
  fi
  git config --global user.name 'github-actions[bot]'
  git config --global user.email '41898282+github-actions[bot]@users.noreply.github.com'
fi

brew update
brew tap --force homebrew/core
brew "${args[@]}"
