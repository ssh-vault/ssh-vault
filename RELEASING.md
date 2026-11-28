# Releasing ssh-vault

A release comes from the exact commit that passed Test & Build on reviewed `main`.
GitHub creates the `X.Y.Z` tag when it publishes the complete release. The
immutable release attestation binds the tag, commit, and assets. Build provenance
also identifies the workflow that built the files. New tags are GitHub-created
lightweight tags. Required commit signatures provide the source review trail.

## Set up publishing

1. Merge the workflow through the regular PR process and wait for Test & Build on
   `main`. Once `CI OK` is available on both branch PRs, require it on `main` and
   `develop` from GitHub Actions. Keep the existing review and signature rules.
2. Disable any still-active legacy Deploy and PackageCloud workflows. Set default
   workflow permissions to read-only. Enable immutable releases and protect
   stable version tags from updates and deletion. Allow the release job to create
   tags.
3. Create a GitHub environment named `release`, restricted to `main`. Add
   `PACKAGECLOUD_TOKEN` for uploads to `nbari/ssh-vault` and `COMMITTER_TOKEN` for
   the Homebrew core formula PR.
4. On crates.io, configure the existing `ssh-vault` crate to trust
   `ssh-vault/ssh-vault`, workflow `release.yml`, environment `release`. Retire
   the old `CRATES_TOKEN` after the first successful Trusted Publishing run.
5. Run `just release-check` on `main`, then set `RELEASE_ENABLED` to `true` in
   the `release` environment.

## Prepare and publish

Install `just` and Cargo Edit, and authenticate `gh` as a maintainer. The live
recipe uses the maintainer's access to check that release immutability is enabled.

1. Use `just bump` for a patch, `just bump-minor` for a minor, or
   `just bump-major` for a major release. Each recipe updates `Cargo.toml` and
   `Cargo.lock`, runs `cargo test --locked`, and signs a commit containing just
   those files. Review the commit, promote it through `develop` to `main`, and
   wait for `CI OK` on the resulting `main` commit.
2. Run `just release-check`. It runs the audit and prepares all ten release files,
   including the checksum file. It works on an already released version and runs
   with read-only repository permissions.
3. Run `just release` on a new version. The recipe follows the specific workflow
   run returned by GitHub. If `main` advances between reading its SHA and dispatch,
   the workflow rejects the mismatch.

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

## Verify a download

Download the asset and `SHA256SUMS`, then run:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh release verify <version> --repo ssh-vault/ssh-vault
gh attestation verify <asset> --repo ssh-vault/ssh-vault \
  --signer-workflow ssh-vault/ssh-vault/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest <commit-sha>
```

Use the commit SHA and Rust version in the release notes.
