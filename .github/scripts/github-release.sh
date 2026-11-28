#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

[[ "$RELEASE_ENABLED" == true ]] || fail 'Complete the setup in RELEASING.md and enable publishing'
marker="<!-- ssh-vault release run ${GITHUB_RUN_ID} at ${GITHUB_SHA} -->"
endpoint="repos/$GITHUB_REPOSITORY/releases"
find_release() {
  gh api --paginate --slurp "$endpoint?per_page=100" |
    jq -c --arg version "$VERSION" '[.[][] | select(.tag_name == $version)] | if length <= 1 then .[0] else error("duplicate releases") end'
}

verify_assets() {
  local metadata=$1
  local expected actual
  expected=$(cd dist && sha256sum -- * | awk '{print $2, "sha256:" $1}' | LC_ALL=C sort)
  actual=$(jq -r '.assets[] | select(.state == "uploaded") | [.name, .digest] | join(" ")' <<< "$metadata" | LC_ALL=C sort)
  diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") ||
    fail 'GitHub asset names or digests differ from the verified build'
  [[ "$(jq '.assets | length' <<< "$metadata")" == "$(wc -l <<< "$expected")" ]] ||
    fail 'Unexpected release assets'
}

existing=$(find_release)
if [[ "$existing" != null ]] && jq -e '.draft | not' <<< "$existing" >/dev/null; then
  echo "Verifying the published release for the retry"
else
  require_main_ancestor
  require_new_version
  if [[ "$existing" != null ]]; then
    jq -e --arg sha "$GITHUB_SHA" --arg marker "$marker" \
      '.target_commitish == $sha and (.body | contains($marker))' <<< "$existing" >/dev/null ||
      fail 'An unrelated draft already exists for this version'
    gh api --method DELETE "$endpoint/$(jq -r .id <<< "$existing")"
  fi

  previous=$(git tag --merged "$GITHUB_SHA" | awk '/^[0-9]+\.[0-9]+\.[0-9]+$/' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
  range="$GITHUB_SHA"
  if [[ -n "$previous" ]]; then range="$previous..$GITHUB_SHA"; fi
  notes=$(mktemp)
  trap 'rm -f -- "$notes"' EXIT
  {
    printf '%s\n\n## Changes\n\n' "$marker"
    awk -v version="$VERSION" '$0 == "## " version {found=1; next} /^## / && found {exit} found {print}' CHANGELOG.md
  } > "$notes"
  if ! grep -q '^\*\|^- ' "$notes"; then
    git log --no-merges --format='- %s (%h)' "$range" | sed '/^- Bump version to /d' >> "$notes"
  fi
  {
    printf "\nBuilt from \`%s\` with Rust %s.\n\n" "$GITHUB_SHA" "$RUSTUP_TOOLCHAIN"
    printf "Verify a download with \`sha256sum --check --ignore-missing SHA256SUMS\`.\n\n"
    printf "Verify provenance with \`gh attestation verify <file> --repo %s --signer-workflow %s/.github/workflows/release.yml --source-ref refs/heads/develop --source-digest %s\`.\n" \
      "$GITHUB_REPOSITORY" "$GITHUB_REPOSITORY" "$GITHUB_SHA"
  } >> "$notes"

  gh release create "$VERSION" dist/* --repo "$GITHUB_REPOSITORY" --draft \
    --target "$GITHUB_SHA" --title "$VERSION" --notes-file "$notes"
  draft=$(find_release)
  jq -e --arg sha "$GITHUB_SHA" --arg marker "$marker" \
    '.draft and .target_commitish == $sha and (.body | contains($marker))' <<< "$draft" >/dev/null ||
    fail 'The draft changed during upload'
  verify_assets "$draft"
  require_new_version
  gh api --method PATCH "$endpoint/$(jq -r .id <<< "$draft")" -F draft=false -f make_latest=true >/dev/null
fi

tag=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$VERSION" --jq '.object | select(.type == "commit").sha')
[[ "$tag" == "$GITHUB_SHA" ]] || fail "Tag $VERSION points to $tag"
release=$(gh api "$endpoint/tags/$VERSION")
jq -e '.immutable and (.draft | not) and (.prerelease | not)' <<< "$release" >/dev/null ||
  fail "Release $VERSION must be immutable and public"
verify_assets "$release"
gh release download "$VERSION" --repo "$GITHUB_REPOSITORY" --dir published
diff -u <(cd dist && sha256sum -- * | LC_ALL=C sort) <(cd published && sha256sum -- * | LC_ALL=C sort)
