# Releasing ssh-vault

A release comes from the exact commit that passed `CI OK` on `develop`.
GitHub creates the `X.Y.Z` tag when it publishes the verified draft. After
the Release run succeeds, `just release` fast-forwards `main` to that same
commit. The immutable release attestation binds the tag, commit, and assets.

## Set up publishing

1. Keep `release.yml` on the default branch so GitHub can dispatch it on
   `develop`. Require `CI OK` from GitHub Actions on `main`. The operator needs
   permission to fast-forward `main` with signed commits.
2. Disable any still-active legacy Deploy and PackageCloud workflows. Set default
   workflow permissions to read-only. Enable immutable releases and protect
   stable version tags from updates and deletion. Allow the release job to create
   tags.
3. Create a GitHub environment named `release`, restricted to `develop`. Add
   `PACKAGECLOUD_TOKEN` for uploads to `nbari/ssh-vault` and `COMMITTER_TOKEN` for
   the Homebrew core formula PR.
4. On crates.io, configure the existing `ssh-vault` crate to trust
   `ssh-vault/ssh-vault`, workflow `release.yml`, environment `release`. Retire
   the old `CRATES_TOKEN` after the first successful Trusted Publishing run.
5. Set `RELEASE_ENABLED` to `true` in the `release` environment once publishing
   is configured.

## Prepare and publish

Install Bash, Git, Just, jq, and Cargo Edit. Authenticate `gh` as a repository
maintainer and set `origin` to `ssh-vault/ssh-vault` on GitHub.com.

1. Use `just bump` for a patch, `just bump-minor` for a minor, or
   `just bump-major` for a major release. Each recipe updates `Cargo.toml` and
   `Cargo.lock`, runs `cargo test --locked`, and signs a commit containing just
   those files. Make the bump on `sandbox` and wait for `CI OK`.
2. Fast-forward `develop` to that commit and wait for `CI OK` on `develop`.
3. Run `just release` when ready to publish. It captures the remote `develop` SHA,
   follows the exact release run, and rechecks `CI OK` before pushing that SHA
   to `main`. The push must be a fast-forward.

For an optional rehearsal, run `just release-check`. It audits and assembles
the ten release files on the tested `develop` commit with publishing disabled.
The rehearsal works on an already released version.

The release builds four archives for Linux x86-64 and ARM64 (musl), Intel macOS,
and x64 Windows. It also creates native DEB/RPM packages for Linux x86-64 and ARM64
and verifies the Cargo package. All Rust build jobs use the same compiler version.
The verified GitHub release supplies the x86-64 packages for PackageCloud, and its
tag supplies the source tarball for Homebrew. The Homebrew check workflow exercises
the formula update in write-only mode against a published tag.

## Recover a failed run

If a bump stops at testing or signing, review the pending Cargo files. Fix the
issue, rerun `cargo test --locked`, then sign the commit for the pending version.

Read the failing job and use **Re-run failed jobs** on the same run for transient
failures. The release job can rebuild a draft owned by that run, or verify an
already-published release. The downstream jobs verify existing uploads and
recognize matching Homebrew updates. A retry of an older version skips delivery
once a newer stable tag exists. GitHub, crates.io, PackageCloud, and Homebrew
complete independently after GitHub publication, so a failure on one service can
leave the others published.

Before publication, source fixes go through a fresh reviewed commit. If a stale
draft remains, inspect it and remove that unpublished draft before dispatching a
new run. After publication, ship source fixes in the next version.

If the release succeeded and the promotion was interrupted, verify the published
tag points to the released SHA and that `CI OK` passed on `develop`. Finish with
`git push --no-follow-tags origin <released-sha>:refs/heads/main`.

## Verify a download

Download the asset and `SHA256SUMS`, then run:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh release verify <version> --repo ssh-vault/ssh-vault
gh attestation verify <asset> --repo ssh-vault/ssh-vault \
  --signer-workflow ssh-vault/ssh-vault/.github/workflows/release.yml \
  --source-ref refs/heads/develop --source-digest <commit-sha>
```

Use the commit SHA and Rust version in the release notes.
