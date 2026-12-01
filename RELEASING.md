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
6. Allow this repository to publish `ghcr.io/ssh-vault/ssh-vault` with its
   `GITHUB_TOKEN`. If the package already exists, grant the repository Write
   access under the package's Actions access settings. A new GHCR package starts
   private. Set its visibility to public if it should support anonymous pulls.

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
The rehearsal works on an already released version and smoke-tests both Linux
container variants on native runners. Those tests also run before `CI OK`.

The release builds four archives for Linux x86-64 and ARM64 (musl), Intel macOS,
and x64 Windows. It also creates native DEB/RPM packages for Linux x86-64 and ARM64
and verifies the Cargo package. All Rust build jobs use the same compiler version.
The verified GitHub release supplies the x86-64 packages for PackageCloud, and its
tag supplies the source tarball for Homebrew. The Homebrew check workflow exercises
the formula update in write-only mode against a published tag.

The same Linux release archives supply the stripped musl binaries for the GHCR
image. The release job stages a two-platform OCI index by digest, extracts and
compares each binary against its release archive, then attests the index before
assigning the exact version tag. A retry requires any existing version tag to
point to the verified index digest. The workflow summary gives the digest-pinned
reference to use for deployment.

## Recover a failed run

If a bump stops at testing or signing, review the pending Cargo files. Fix the
issue, rerun `cargo test --locked`, then sign the commit for the pending version.

Read the failing job and use **Re-run failed jobs** on the same run for transient
failures. The release job can rebuild a draft owned by that run, or verify an
already-published release. The downstream jobs verify existing uploads and
recognize matching Homebrew updates. A retry of an older version skips delivery
once a newer stable tag exists. GHCR, crates.io, PackageCloud, and Homebrew run
independently after GitHub publication, so a failure on one service can leave the
others published. Check the OCI digest in the release summary before promoting
`main` after a retry.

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
To verify the container, set `SSH_VAULT_IMAGE` to the digest-pinned reference
from the run summary and `RELEASE_SHA` to the released commit.

```sh
gh attestation verify "oci://$SSH_VAULT_IMAGE" --repo ssh-vault/ssh-vault \
  --signer-workflow ssh-vault/ssh-vault/.github/workflows/release.yml \
  --source-ref refs/heads/develop --source-digest "$RELEASE_SHA"
```

## Run the container

On Linux amd64 or arm64, install the native Rust musl target, `musl-tools`,
`ca-certificates`, `file`, and `jq`. Run `just image` with Docker or
`CONTAINER_ENGINE=podman just image` to build and test `localhost/ssh-vault:local`.
Set `CA_BUNDLE` if your distribution stores its CA bundle outside
`/etc/ssl/certs/ca-certificates.crt`.

The scratch image contains the CLI and a CA bundle for HTTPS key lookups. It
runs as UID and GID `65532`, with `HOME=/home/ssh-vault`. Local key operations
can use read-only input mounts. Remote key URLs require HTTPS. Public keys are
cached for offline use and refreshed after 30 days when reachable; `--refresh`
forces a fresh public-key request. Remote private keys are cached for repeated
views after retrieval links expire. Remote lookups need a writable volume at
`$HOME` for caching. Use dedicated storage with restricted permissions for
cached keys or plaintext output. The image has no time-zone database, shell,
or editor. Use `create -i <file>` for
decryption, use `view -o <writable-path>` to keep plaintext out of Job logs.

### Kubernetes Job

Run from the repository root. Set `SSH_VAULT_IMAGE` to the digest-pinned
reference from the Release run summary. Substitute your own public key for the
test fixture when running the Job against real input.

```sh
: "${SSH_VAULT_IMAGE:?Set SSH_VAULT_IMAGE to the digest-pinned release reference}"
kubectl create configmap ssh-vault-key --from-file=key.pub=test_data/ed25519.pub \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: ssh-vault-fingerprint
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ssh-vault
          image: ${SSH_VAULT_IMAGE}
          args: ["fingerprint", "-k", "/input/key.pub"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: key
              mountPath: /input
              readOnly: true
      volumes:
        - name: key
          configMap:
            name: ssh-vault-key
EOF
kubectl wait --for=condition=complete --timeout=120s job/ssh-vault-fingerprint
kubectl logs job/ssh-vault-fingerprint
```

For a private package, create an image pull Secret named `ghcr-pull` in the
Job's namespace. Use a GitHub account with read access to the package and a
classic PAT scoped to `read:packages`. Add `imagePullSecrets: [{name: ghcr-pull}]`
under `spec.template.spec` in the Job. If your Docker config already contains
GHCR credentials, import that file. A config that uses a credential helper
must be converted to one that contains the inline credentials for Kubernetes.

```sh
kubectl create secret generic ghcr-pull --type=kubernetes.io/dockerconfigjson \
  --from-file=".dockerconfigjson=$GHCR_DOCKER_CONFIG"
```

See the [GHCR visibility and access guide](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)
and [Kubernetes private registry guide](https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/).
