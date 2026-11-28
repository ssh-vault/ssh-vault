test: clippy fmt
  cargo test

clippy:
  cargo clippy --all-targets --all-features

fmt:
  cargo fmt --all -- --check

coverage:
  CARGO_INCREMENTAL=0 RUSTFLAGS='-Cinstrument-coverage' LLVM_PROFILE_FILE='coverage-%p-%m.profraw' cargo test
  grcov . --binary-path ./target/debug/deps/ -s . -t html --branch --ignore-not-existing --ignore '../*' --ignore "/*" -o target/coverage/html
  firefox target/coverage/html/index.html
  rm -rf *.profraw

# Bump the version, run tests, and commit the release bump.
bump: (_bump "patch")

bump-minor: (_bump "minor")

bump-major: (_bump "major")

_bump kind:
  #!/usr/bin/env bash
  set -euo pipefail
  if ! git diff --quiet -- Cargo.toml Cargo.lock || ! git diff --cached --quiet -- Cargo.toml Cargo.lock; then
    echo 'Cargo.toml or Cargo.lock already has changes. Review and finish that version update first.' >&2
    exit 1
  fi
  cargo set-version --offline --package ssh-vault --bump {{quote(kind)}}
  cargo test --locked
  package_id=$(cargo pkgid --locked --offline --package ssh-vault)
  version=${package_id##*[#@]}
  git commit -S --only -m "Bump version to $version" -- Cargo.toml Cargo.lock

# Build and check the exact main commit, including all release files.
release-check: (_release "false")

# Publish the exact main commit after its release checks pass.
release: (_release "true")

_release publish:
  #!/usr/bin/env bash
  set -euo pipefail
  repo=ssh-vault/ssh-vault
  publish={{quote(publish)}}
  if [[ "$publish" == true ]]; then
    [[ "$(gh api "repos/$repo/immutable-releases" --jq .enabled)" == true ]] || {
      echo 'Enable immutable releases before publishing. See RELEASING.md.' >&2
      exit 1
    }
  fi
  sha=$(gh api "repos/$repo/git/ref/heads/main" --jq .object.sha)
  run=$(gh api --method POST "repos/$repo/actions/workflows/release.yml/dispatches" \
    -H 'X-GitHub-Api-Version: 2026-03-10' -f ref=main -f "inputs[expected_sha]=$sha" \
    -F "inputs[publish]=$publish" --jq .workflow_run_id)
  [[ "$run" =~ ^[0-9]+$ ]]
  gh run watch "$run" --repo "$repo" --exit-status
