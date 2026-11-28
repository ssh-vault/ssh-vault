#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

[[ "$GITHUB_REF" == refs/heads/develop && "$GITHUB_SHA" == "$EXPECTED_SHA" ]] ||
  fail 'Dispatch on develop with the expected head SHA. If develop moved, check CI again.'
[[ "$(git rev-parse HEAD)" == "$EXPECTED_SHA" ]] || fail 'Checkout does not match the expected SHA'
require_main_ancestor
bash .github/scripts/ci-ok-status.sh "$GITHUB_REPOSITORY" "$GITHUB_SHA"

rustup toolchain install stable --profile minimal
rust=$(rustc +stable --version | awk '{print $2}')
stable_version "$rust" || fail "Invalid Rust version $rust"
VERSION=$(cargo +stable metadata --locked --no-deps --format-version 1 |
  jq -er '.packages[] | select(.name == "ssh-vault").version')
stable_version "$VERSION" || fail "Invalid release version $VERSION"
if [[ "$PUBLISH" == true ]]; then
  require_new_version
fi
printf 'version=%s\nrust=%s\n' "$VERSION" "$rust" >> "$GITHUB_OUTPUT"
