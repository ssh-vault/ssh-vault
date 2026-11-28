#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

[[ "$GITHUB_REF" == refs/heads/main && "$GITHUB_SHA" == "$EXPECTED_SHA" ]] ||
  fail 'Dispatch on main with the expected head SHA. If main moved, dispatch again.'
[[ "$(git rev-parse HEAD)" == "$EXPECTED_SHA" ]] || fail 'Checkout does not match the expected SHA'

run=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/build.yml/runs" \
  -f branch=main -f event=push -f "head_sha=$GITHUB_SHA" -F per_page=1 \
  --jq '.workflow_runs[0].id // empty')
[[ -n "$run" ]] || fail "No Test & Build push run on main for $GITHUB_SHA"
jobs=$(gh api --paginate --slurp "repos/$GITHUB_REPOSITORY/actions/runs/$run/jobs?filter=latest&per_page=100")
jq -e 'map(.jobs[]) | any(.name == "CI OK" and .status == "completed" and .conclusion == "success")' \
  <<< "$jobs" >/dev/null || fail "CI OK must pass in Test & Build run $run"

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
