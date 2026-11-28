#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

crate_filename="ssh-vault-${VERSION}.crate"
download_dir="${RUNNER_TEMP:?}/ssh-vault-downloads"
verified_crate="$download_dir/$crate_filename"
registry_match() {
  local record
  record=$(curl --fail --silent --show-error --retry 2 --max-time 30 https://index.crates.io/ss/h-/ssh-vault |
    jq -sc --arg version "$VERSION" '[.[] | select(.vers == $version)] | if length <= 1 then .[0] else error("duplicate registry records") end') ||
    fail 'Unable to read the crates.io index'
  [[ "$record" != null ]] || return 1
  jq -e --arg digest "$digest" '.cksum == $digest and (.yanked == false)' <<< "$record" >/dev/null ||
    fail "crates.io already has a yanked or different $VERSION package"
}

if [[ "$1" == prepare ]]; then
  if ! current_release; then exit 0; fi
  download_assets "$download_dir" "$crate_filename"
  digest=$(sha256sum "$verified_crate" | cut -d ' ' -f 1)
  if registry_match; then
    echo "crates.io already has the verified $VERSION package"
    exit 0
  fi
  cargo package --locked --no-verify
  cmp "$verified_crate" "target/package/$crate_filename" ||
    fail 'The crates.io package differs from the attested release package'
  echo 'publish=true' >> "$GITHUB_OUTPUT"
else
  [[ "$1" == publish ]] || fail 'Expected prepare or publish'
  if ! current_release; then exit 0; fi
  digest=$(sha256sum "$verified_crate" | cut -d ' ' -f 1)
  if registry_match; then exit 0; fi
  cargo publish --locked --no-verify
  for attempt in {1..10}; do
    if registry_match; then exit 0; fi
    if [[ "$attempt" != 10 ]]; then sleep 6; fi
  done
  fail 'The uploaded crate has not appeared in the index. Re-run this job to verify it.'
fi
